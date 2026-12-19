<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0019 – Notifications

- **Status:** accepted in discussion with the maintainer on 2026-12-19; first implementation 2026-12-19 (section 14
  says what it settled and what is still open). Building block E of the building blocks for programs
  ([0014](0014-building-blocks-for-programs.md)).
- **Scope:** telling a person something – "an approval is waiting", "a receipt is due", "a document was shared with
  you" – on the channel the person chose, for kernoid and for any program built on it or beside it. A server crate
  `kernoid-notify` (AGPL), an SDK module and settings in the app kit (MIT). Push as transport stays
  [0007](0007-push-notifications.md); jobs, digests and retries run on [0018](0018-jobs.md).

## 1. Why

[0007](0007-push-notifications.md) wakes devices: it says *that* something changed, never what. A program that wants
to *say* something to a person has had to build the rest itself:

- notenwart has its own: notices in the app and by mail over SMTP, digests, settings per kind, a worker every 60
  seconds (`notenwart/crates/notenwart-app/src/notify.rs`, `mail.rs`, migration `0012_notifications.sql`, where
  columns for push wait for "later").
- aktujo needs it: invitations go by mail "through kernoid's crate", everything else is left to "notifications (a
  document of its own)" (aktujo RFC 0011).
- kernoid writes its own notices one by one: shares, uploads through links (a mail to the link's maker after two
  minutes of quiet, migration 0043), messages in the account's language (migration 0044).

What they share – a person, a kind of notice, channels, a person's choice of channel, collecting notices into one
mail, quiet hours – is generic. What a notice says is the program's.

## 2. Decisions

1. **One place per person.** kernoid runs the building block as a service `notifications`: a person has one inbox and
   one place for settings across every program that logs in with kernoid. Programs hand notices to it through a
   service account with the right `notify` in their project ([0001](0001-data-and-event-model.md), 7.5).
2. **Or embedded.** A program without kernoid (notenwart today) takes the same crate into its own process and
   database, as [0009](0009-kernoid-in-other-servers.md) does for identity. Recipients are then opaque identifiers
   of the program's own.
3. **Channels:** the inbox in the app, push ([0007](0007-push-notifications.md)), mail. No SMS (cost, and the number is
   personal data kernoid does not otherwise keep). Matrix is **OPEN** (section 10).
4. **Security notices are always sent by mail and cannot be switched off** – a new login, a changed password, reset
   factors or keys, a new app password. The rule of [0006](0006-end-to-end-encryption.md), 1: what raises security
   and disturbs no system is always on.
5. **Sealed notices:** a program whose server cannot read its data (aktujo) seals title and text to the recipient;
   kernoid only routes them (section 6).
6. **Webhooks are not channels.** An operator who wants events in another system uses actions and hooks
   ([0001](0001-data-and-event-model.md), 8).

## 3. Model

A **notice** is:

| Field | Meaning |
|---|---|
| `id` | UUIDv7 |
| `recipient` | an account (kernoid) or an opaque identifier (embedded) |
| `program` | the program that sent it: a project of kernoid, or a fixed name when embedded; kernoid's own notices are `kernoid` |
| `kind` | a name the program declares, such as `approval.waiting` |
| `subject` | the object it is about – `type:id` – for grouping, dedupe and the link |
| `urgency` | `low`, `normal`, `high`, `urgent` |
| `content` | title, text, link, actions (each a label and a link) – or `sealed` (section 6) |
| `created`, `expires` | when it was made; after `expires` it is not delivered and leaves the inbox |
| `language` | chosen when it is made (section 3.2) |

### 3.1 Kinds

A program declares its kinds once (and again when they change), each with:

- its default channels and urgency,
- whether a tenant may make it mandatory,
- whether it is a **security** kind (only kernoid's own and those of `kernoid-auth` may be),
- a group text in each language for collected notices ("{n} approvals are waiting").

A kind that is not declared is refused.

### 3.2 Language

The program gives its texts in each language it has (at least English). kernoid picks one in this order: the
account's language, then the tenant's, then English – the order kernoid's own mails use since migration 0044.

### 3.3 Preferences

Preferences are kept per **account × program × kind**, and each layer falls back to the one before it: the kind's
default, then the tenant's default, then the account's own setting.

| Setting | Values |
|---|---|
| channels | any of `inbox`, `push`, `mail` (the inbox is always on) |
| delivery | `now`, or collected `hourly`, `daily` at a time, `weekly` on a day at a time |
| quiet hours | a span of local time with the account's time zone (jiff) |

A tenant may make a kind **mandatory**: the account sees it but cannot switch its channels off.

## 4. Delivery

1. A notice is stored in the transaction of whoever sends it. Embedded, that is the program's own transaction:
   notice and cause exist together or not at all, and a job is queued in the same transaction
   ([0018](0018-jobs.md)).
2. **Dedupe:** a notice with the same recipient, program, kind and subject as an undelivered one replaces it (newer
   content, the higher urgency).
3. **Decide** – a pure function, `decide(notice, preferences, now) -> Plan`:
   - expired → nothing;
   - security kind → mail now, plus whatever else is chosen;
   - otherwise the chosen channels; for each, `now`, `at(t)` (the next collection time) or `after_quiet(t)` (the end
     of quiet hours);
   - `urgent` passes quiet hours and collections.
4. **Push** is a `StateChange` of the type `Notification` through the account's push subscriptions
   ([0007](0007-push-notifications.md), 3). It says nothing but that the inbox changed: the app reads the notice over
   its own connection. A device that gave keys (RFC 8291) may get title and text encrypted to it – the question
   [0007](0007-push-notifications.md), 2 leaves OPEN, answered here only for notices: content in a push is either
   encrypted to the device or absent.
5. **Mail:**
   - through kernoid's mail client (`kernoid_smtp::client`; the outbox where kernoid keeps mail, `mail.notification_relay`
     where it does not);
   - written with kernoid-mime, text and HTML;
   - with `List-Unsubscribe` and `List-Unsubscribe-Post` (RFC 8058) for one click that switches that kind's mail off
     (not for security kinds, which carry neither header);
   - a collected mail groups notices by program and kind and uses the group texts.
6. **Collections** are scheduled jobs ([0018](0018-jobs.md)): one per account and collection time, with the key
   `notify:digest:<account>:<slot>` so that it runs once across processes.
7. **Limits per recipient:**
   - at most N mails an hour outside security kinds (default 20), the rest moved into the next collection;
   - at most M notices per program and recipient a day (default 500), beyond which a program's notices are refused
     with a problem the program sees.

   Limits beyond these are [0021](0021-limits.md).
8. **Retries** are the queue's; a mail the queue gives up on is marked in the inbox (`undelivered`).

## 5. APIs

### 5.1 Rust

```rust
pub struct Notify { /* pool, mail client, pusher, clock */ }

impl Notify {
    pub async fn declare(&self, program: &ProgramId, kinds: &[KindSpec]) -> Result<(), NotifyError>;
    pub async fn send(&self, tx: &mut PgConnection, notice: NewNotice) -> Result<NoticeId, NotifyError>;
    pub async fn inbox(&self, recipient: &Recipient, query: InboxQuery) -> Result<Page<Notice>, NotifyError>;
    pub async fn mark(&self, recipient: &Recipient, ids: &[NoticeId], state: Mark) -> Result<(), NotifyError>;
    pub async fn preferences(&self, recipient: &Recipient) -> Result<Preferences, NotifyError>;
    pub async fn set_preference(&self, recipient: &Recipient, p: PreferenceChange) -> Result<(), NotifyError>;
    pub fn worker(&self) -> impl kernoid_queue::Handler; // delivery and collections
}

/// Pure, in the kit as well: what happens to a notice now.
pub fn decide(notice: &NoticeHead, prefs: &Effective, now: jiff::Timestamp) -> Plan;
```

### 5.2 HTTP

- **Programs:**
  - `POST /v1/notify/kinds` (declare),
  - `POST /v1/notify/notices` (send; a service account with `notify` in the program's project; `recipient` an account
    of a tenant that granted the project).

  The same in GraphQL.
- **Accounts:** the inbox and preferences in REST (`/v1/account/notifications…`) and GraphQL, as the account's other
  everyday settings – a session or an app token ([0001](0001-data-and-event-model.md), 7.1).
- **Tenant administrators:** defaults and mandatory kinds (`/v1/tenant/notify…`), with the permission
  `tenant.notify.manage`.

### 5.3 JMAP for the apps

The capability `https://kernoid.dev/jmap/notifications` gives `Notification/get`, `/changes`, `/query` and `/set`.
`/set` may only change `isRead` and `isArchived`, and destroy. The properties:

| Property | Type |
|---|---|
| `id` | Id |
| `program`, `kind` | String |
| `subject` | String (`type:id`) |
| `urgency` | String |
| `title`, `text` | String\|null (null when sealed) |
| `link` | String\|null |
| `actions` | `{label, link}[]` |
| `sealed` | String\|null (base64url of the sealed content) |
| `created`, `expires` | UTCDate |
| `isRead`, `isArchived` | Boolean |
| `delivery` | `{channel: state}` – `sent`, `waiting`, `collected`, `undelivered` |

`NotificationPreference/get` and `/set` give the preferences.

The SDK (`kernoid_client::notifications`) wraps them. `kernoid_shell` gets the bell, the inbox and a section in the
account for preferences; the web app and the terminal app get the same.

## 6. Sealed notices

A program whose server holds only ciphertext lets the **sending device** seal the content. Two forms:

- **Streams:**
  - to the recipient person's key in a space ([0012](0012-streams.md), 4 and 7), with the space and the person
    named;
  - sealed as a link of the person's key is (X-Wing, [0012](0012-streams.md), 5), under the context
    `kernoid notice v1\0` followed by space, person and notice id.
- **OpenPGP:** to the account's key ([0006](0006-end-to-end-encryption.md), 4), as an OpenPGP message.

The server stores and routes the sealed bytes; it never sees title or text. A device opens them in the app or in the
web app's service worker.

**Mail for a sealed notice says only the program and the kind's group text**, with a link ("New in aktujo: a
document was shared with you"). Whether *unsealed* notices show their text in mail is the tenant's setting, on by
default.

## 7. Storage

Tables of their own, in kernoid's database or the program's schema when embedded:

- `notify_kinds` (program, kind, specification);
- `notify_notices` (the fields of section 3, `content` sealed with the tenant's key as other content –
  `kernoid_store::crypto` –, or the sealed bytes as they came);
- `notify_deliveries` (notice, channel, state, when);
- `notify_preferences` (scope, program, kind, setting);
- no counters of its own: the limits per recipient are meters of [0021](0021-limits.md) (`notify.mail`,
  `notify.sent`), counted there.

Notices are data, not events: an inbox changes often and is personal; what an administrator decides – defaults,
mandatory kinds – is an event of the tenant. Notices leave after `expires` or 90 days after they were archived
(a setting per tenant). Every change `NOTIFY`s `kernoid_mail`, as other data does, so JMAP push follows.

## 8. kernoid's own notices

They move onto the building block in its first release:

- shares of mail, collections and files,
- uploads through links (the quiet of two minutes becomes a collection),
- invitations to spaces and vaults,
- the security notices of section 2.4,
- quotas.

Their texts stay those of today, now as declared kinds of the program `kernoid`.

## 9. Security

- A program sends only to accounts of tenants that granted its project, only kinds it declared, and is limited
  (section 4.7). A notice's link must be `https` on a host the program's application lists as its own (redirect
  URIs, [0001](0001-data-and-event-model.md), 7.2) – no notice links elsewhere.
- Texts are text: no HTML from programs. Mail's HTML is kernoid's own template with the text escaped.
- One-click unsubscribe tokens are random, stored as a hash, bound to account, program and kind, and switch off
  nothing but that kind's mail.
- No notice is made from an unauthenticated request ([kernoid CLAUDE.md](../CLAUDE.md), rules).
- Embedded, recipients are opaque: the building block never resolves them to addresses itself; the program gives
  the mail address through a trait (`Recipients`), and without one there is no mail channel.

## 10. Tests

- `decide` against a table of cases: each urgency, quiet hours across midnight and across a change of daylight
  saving time, collections, mandatory and security kinds, expiry.
- Delivery against a local mail server and a local push service (as `tests/web_push.rs`):
  - dedupe, collections running once with two workers,
  - limits,
  - the RFC 8058 POST,
  - a sealed notice that the server cannot read.
- JMAP `Notification/*` with `changes` and push.
- The SDK against a real kernoid (`scripts/client-check.sh`).

## 11. Not part of it

- What a notice says – the program's.
- Chat. falkOSS runs Matrix; kernoid is its login.
- SMS.
- Webhooks (actions and hooks).
- Push through Apple and Google: [0007](0007-push-notifications.md), 4, with 1.0.

## 12. Implementation plan

1. The pure part in the kit: `decide`, collection times and quiet hours, with tests.
2. `kernoid-notify`: tables, `send`, `inbox`, preferences, delivery on `kernoid-queue`, mail with RFC 8058, push.
3. REST, GraphQL, JMAP `Notification/*`; the service `notifications` in `[services]`.
4. Sealed notices (streams and OpenPGP), opened in the SDK, the web app's service worker and the apps.
5. SDK module, `kernoid_shell` (bell, inbox, preferences), the web app, the terminal app.
6. kernoid's own notices moved over (section 8).
7. Embedded use, tried against a small program in the tests; notenwart's move is notenwart's to plan.

## 13. Open

- **OPEN:** Matrix as a channel – a bot of the operator's in rooms the person names, or not at all.
- **OPEN:** whether actions in a notice ("Approve") may act without opening the program – a signed one-time link
  would do it, but it moves a decision out of the program's own checks.
- **OPEN:** retention of the inbox (90 days after archiving is a starting value, not measured).
- **OPEN:** the limits of section 4.7 are starting values, to be measured.

## 14. As built (2026-12-19)

The first implementation settled these points; where it departs from the sections above, this section holds.

- **Crates.** `kernoid-notify` (AGPL) holds storage, `send`, the inbox, preferences, delivery and the mail it writes;
  the pure part (`policy`: `effective`, `decide`, collection times, quiet hours) lives in it too. **OPEN:** moving
  `policy` into the kit (MIT) once an app needs to decide on a device. kernoid's side – who an account is, sealing with
  the tenant's key, mail, Web Push, the HTTP API – is `kernoid_server::notify`; JMAP is `kernoid-jmap`
  (`notifications.rs`); the SDK is `kernoid_client::notifications`.
- **Migration 0090** (`notify_kinds`, `notify_recipients` – the inbox's modseq –, `notify_notices`, `notify_destroyed`
  for `/changes`, `notify_deliveries`, `notify_preferences`, `notify_unsubscribe` – one-click tokens by their
  SHA-256). In kernoid's one migration history, not a schema of its own: **OPEN** with [0014](0014-building-blocks-for-programs.md)'s
  question of migrations per building block for embedded use.
- **Collections are for mail only.** Push says only that the inbox changed, so it never waits for a collection – it
  waits only for quiet hours. A collection time that falls into quiet hours moves to their end.
- **Delivery** runs without `kernoid-queue`, which does not exist yet: the worker (`kernoid_server::notify::run`, role
  `worker`) takes due deliveries with `FOR UPDATE SKIP LOCKED`, one per transaction, and a recipient's collection
  together, so that several processes send each once. Retries: five attempts, waiting 2, 4, 8 … minutes, then
  `undelivered`. **OPEN:** moving onto `kernoid-queue` ([0018](0018-jobs.md)) once it exists.
- **Limits** (section 4.7) are counted from the notices and deliveries themselves, not from meters. **OPEN:** the
  meters of [0021](0021-limits.md) once `kernoid-limits` exists.
- **Programs** are the projects of a tenant; a program's name in `notify_kinds` is the project's id. A program sends
  with the bearer token of a service account ([0003](0003-accounts-logins-services.md), 9) holding the project role
  `notify` – a project role, not a permission of the tenant: a project defines its roles, and `notify` is one the
  project's administrators add and give (`kernoid_oidc::notify::NOTIFY_ROLE`). The role is read again at every
  request. Links of a program's notices must be https
  on a host of its applications' redirect URIs; recipients are active accounts of the project's tenant or of a tenant
  that granted the project. Programs never declare security kinds.
- **The service** `notifications` in `[services]` is on by default; off, there are no routes, no JMAP capability and
  no worker. **OPEN:** switching it per tenant (RFC 0008, 4) – today every tenant of an installation has it.
- **Permissions:** a tenant's defaults are read with `directory.read` and set with `tenant.notify.manage`, as the
  event `tenant.notify_default_set`, projected into `notify_preferences`.
- **Mail** goes through the queue of the mail store where kernoid keeps mail, otherwise through
  `mail.notification_relay`; without `mail.notification_from` there is no mail channel. A tenant may switch off texts
  in mail (`mailText: false`): mail then names only the program and the group text and links to the inbox, as for
  sealed notices.
- **Push** reaches every push subscription of the account without types or with `Notification` among them, without
  content. **OPEN:** content encrypted to the device (section 4.4).
- **kernoid's own notices:** so far only uploads through links moved (kind `link.arrivals`; the quiet of two minutes
  stays as it was instead of becoming a collection). **OPEN:** shares, invitations to spaces and vaults, the security
  notices and quotas (section 8).
- **Sealed notices** are stored and routed; opening them in the SDK, the web app and the apps is **OPEN**, as are
  `kernoid_shell`'s bell, inbox and preferences, the web app and the terminal app (section 12, steps 4 and 5).
- **Ids** in JMAP: notices by their UUID; preferences as `<program>/<kind>`. The inbox's state is its modseq;
  `Notification/queryChanges` answers `cannotCalculateChanges`.

