<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0019 – Notifications and push

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how a program tells a person something – "an approval is waiting", "a document was shared with
you" – on the channels the person chose: an inbox, push and mail. It defines notices and the kinds a program declares,
preferences per account, program and kind, the delivery decision with collections and quiet hours, mandatory and
security kinds, sealed notices whose content the server cannot read, and the APIs for programs, accounts and apps.
kernoid runs it as the service `notifications`, one inbox per person across every program that logs in with kernoid; a
program MAY also embed it. The feature `notify` of `kernoid-platform` (AGPL) implements it. Push as a transport is
sections 8 to 12.

This document defines how kernoid wakes a device that holds no connection to it when something changed: browsers
(Web Push), Android (UnifiedPush, Firebase Cloud Messaging) and iOS (Apple Push Notification service). It defines
what a notification carries, the JMAP push subscriptions devices register, the operator's settings for vendor push
services, and the push relay. An app that is open needs none of this: it hears changes over JMAP's EventSource or
WebSocket or IMAP `IDLE` (KPR 0002, 11).

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Program**: the sender of notices. In kernoid, a project of a tenant (KPR 0001); the program's name is the
  project's id. kernoid's own notices have the program `kernoid`. Embedded, a fixed name.
- **Recipient**: an account in kernoid; embedded, an opaque identifier of the program's own.

## 1. Notices

| Field | Meaning |
|---|---|
| `id` | UUIDv7 |
| `recipient` | an account, or an opaque identifier when embedded |
| `program` | the program that sent it |
| `kind` | a name the program declared, such as `approval.waiting` |
| `subject` | the object it is about – `type:id` – for grouping, dedupe and the link |
| `urgency` | `low`, `normal`, `high`, `urgent` |
| `content` | title, text, link, actions (each a label and a link) – or `sealed` (section 6) |
| `created`, `expires` | when it was made; after `expires` it is not delivered and leaves the inbox |
| `language` | chosen when it is made (section 1.2) |

Notices are data, not events. What an administrator decides – a tenant's defaults and mandatory kinds – is an event of
the tenant.

### 1.1 Kinds

A program declares its kinds (and declares them again when they change). Each kind has:

- optionally a **title** by language, then at least in English ("Approvals waiting for you"): what people choose it by in
  their preferences. An app shows it in the person's language, else in English, and without a title the program's name
  with the kind's own. kernoid's own kinds have one, so that no app keeps a list of them;
- its default channels and urgency;
- whether a tenant may make it mandatory;
- whether it is a **security** kind – only kernoid's own kinds and those of `kernoid-auth` may be; programs MUST NOT
  declare one;
- a group text in each language for collected notices ("{n} approvals are waiting").

A notice of an undeclared kind is refused.

### 1.2 Language

The program gives its texts in each language it has, at least English. The language is the account's, else the
tenant's, else English.

### 1.3 Preferences

Preferences are kept per **account × program × kind**. Each layer falls back to the one before: the kind's default,
the tenant's default, the account's own setting.

| Setting | Values |
|---|---|
| channels | any of `inbox`, `push`, `mail` (the inbox is always on) |
| delivery | `now`, or collected `hourly`, `daily` at a time, `weekly` on a day at a time |
| quiet hours | a span of local time in the account's time zone |

A tenant MAY make a kind **mandatory**: the account sees it but cannot switch its channels off –
not through the link in a mail either. A setting of the account for that kind that leaves one of them out MUST be refused,
not kept without effect; one for every kind is kept and holds for the others. A default that says `mandatory` MUST be
refused where no kind it is for may be.

**Security notices** – a new login, a changed password, reset factors or keys, a new app password – are always sent
by mail and cannot be switched off.

## 2. Delivery

1. A notice is stored in the sender's transaction, so notice and cause exist together or not at all.
2. **Dedupe:** a notice with the same recipient, program, kind and subject as an undelivered one replaces it, with the
   newer content and the higher urgency.
3. **Decide** – a pure function, `decide(notice, preferences, now) -> Plan`:
   - expired → nothing;
   - security kind → mail now, plus whatever else is chosen;
   - otherwise each chosen channel at `now`, `at(t)` (the next collection time) or `after_quiet(t)` (the end of
     quiet hours);
   - `urgent` passes quiet hours and collections.

   Collections apply to mail only; push waits only for quiet hours. A collection time inside quiet hours moves to
   their end.
4. **Push:** a `StateChange` of type `Notification` (section 10) to every push subscription of the account that has no
   types or lists `Notification`. It carries no content and says only that the inbox changed; the app reads the notice
   over its own connection. It is sent with a `Topic` (RFC 8030, 5.4) – one per subscription and urgency, which tells the
   push service nothing –, so that a device that was away gets the newest alone, and a repeated one once.
5. **Mail:** through the server's mail queue where it keeps mail, otherwise through the configured notification relay;
   without a configured sender address (`mail.notification_from`) there is no mail channel. Mail is written as text
   and HTML. It carries `List-Unsubscribe` and `List-Unsubscribe-Post` (RFC 8058), which switch off that kind's mail
   with one click; security kinds, and kinds whose mail the tenant requires, carry neither. A collected mail groups notices by program and kind and uses the group
   texts. A tenant MAY switch off texts in mail; mail then names only the program and the group text and links to the
   inbox.
6. **The worker** runs a job of the queue (KPR 0018) whenever a recipient has something due; it is added in the
   transaction that stores the notice. A program without a queue asks for what is due on a timer; one with a queue
   does so every minute, for what no job is left for. Both deliver the same way (section 2.1).
   A delivery is tried five times, waiting 2, 4, 8 … minutes in between; then it is marked `undelivered` in the inbox.
7. **Limits per recipient**, counted from the stored notices and deliveries:
   - at most 20 mails an hour outside security kinds; the rest move into the next collection;
   - at most 500 notices per program and recipient a day; beyond that, a program's notices are refused with a problem
     the program sees.

### 2.1 At least once

Mail and push are sent **at least once**. Nothing is locked while the way out takes its time:

1. A short transaction takes a due delivery – or all collected mail of the recipient that is due, so that a collection
   runs once – for a **lease** of 5 minutes: the end of the lease becomes its `due`.
2. It is sent, for at most 2 minutes, outside any transaction. What takes longer counts as failed.
3. A second transaction records what became of it, only if the delivery still has the `due` of step 1.

- Several processes send each delivery once, as long as none of them dies.
- A process that dies between sending and step 3, or whose mail server accepts a mail after the 2 minutes, leaves a delivery
  that **is sent again**. After a crash that is when the lease ends. What was taken and never recorded counts as a try.
- A mail MUST have the same `Message-ID` each time it is sent: a hash of the ids of its notices and of when each got its
  present content, at the domain of the sender's address. Receivers can fold the repeat; not all of them do.
- A notice that is replaced while it is sent loses its delivery and gets a new one: the newer content is sent, with another
  `Message-ID`. Of a recipient who is erased meanwhile nothing is recorded.

## 3. Rust interface

`Notify` declares kinds, sends notices in the caller's transaction – or, where there is no cause to go with, in one of
its own –, and reads and changes the inbox and the preferences. It works in PostgreSQL and in SQLite (KPR 0025).
`decide` is a pure function.

Who recipients are, and how mail and push are sent, the embedding program supplies through the traits `Recipients`,
`Mailer` and `Pusher`. Without a `Recipients` that gives addresses there is no mail channel; the building block never
resolves an opaque recipient by itself. Content is sealed at rest through a `Sealer` (in kernoid, the tenant's key).

## 4. HTTP

- **Programs**, with the bearer token of a service account (KPR 0003) holding the project role `notify`, read again at
  every request:
  - `POST /v1/notify/kinds` – declare;
  - `POST /v1/notify/notices` – send; the recipient MUST be an active account of the project's tenant or of a tenant
    that granted the project.
- **Accounts**: the inbox and preferences at `/v1/account/notifications…`, with a session or an app token.
  They see the kinds of kernoid's own and of the programs that may send to them – of projects that are their tenant's or
  granted to it –, not which programs other tenants run.
- **Tenant administrators**: defaults and mandatory kinds at `/v1/tenant/notify…`, read with `directory.read`, set with
  `tenant.notify.manage` as the event `tenant.notify_default_set`.
- **One-click unsubscribe**: `/notify/unsubscribe/{token}` (RFC 8058). For a kind the tenant made mandatory since, it
  changes nothing and says so (`403`).

Everything is available in GraphQL as well.

## 5. JMAP

The capability `https://kernoid.dev/jmap/notifications` gives `Notification/get`, `/changes`, `/query`, `/queryChanges`
and `/set`. `/set` may only change `isRead` and `isArchived`, and destroy. `/queryChanges` answers
`cannotCalculateChanges`. The state is the inbox's modseq; `/changes` answers as every journal does (KPR 0002, 6).

| Property | Type |
|---|---|
| `id` | Id (the notice's UUID) |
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

`NotificationPreference/get` and `/set` give the preferences; their ids are `<program>/<kind>`.

## 6. Sealed notices

A program whose server holds only ciphertext lets the sending device seal the content. Two forms:

- **Streams:** to the recipient person's key in a space (KPR 0012), naming the space and the person; sealed as a link of
  the person's key is (X-Wing), with the context `kernoid notice v1\0` followed by space, person and notice id.
- **OpenPGP:** to the account's key (KPR 0006), as an OpenPGP message.

The server stores and routes the sealed bytes and never sees title or text. Mail for a sealed notice names only the
program and the kind's group text, with a link.

## 7. Storage

Tables, in kernoid's database or in the program's schema when embedded:

| Table | Holds |
|---|---|
| `notify_kinds` | program, kind, specification, title |
| `notify_recipients` | the inbox's modseq per recipient |
| `notify_notices` | the fields of section 1; content sealed at rest, or the sealed bytes as they came |
| `notify_destroyed` | destroyed notices, for `/changes` |
| `notify_deliveries` | notice, recipient, channel, state, tries, when it is due or its lease ends |
| `notify_preferences` | scope, program, kind, setting |
| `notify_unsubscribe` | one-click tokens by their SHA-256 |

Notices leave after `expires`, or 90 days after they were archived (a setting per tenant). Every change wakes
who waits for changes of `notify_recipients` (KPR 0025, 3), and with them the JMAP push stream (KPR 0002, 11.1).

The inbox is read by a position, as JMAP and the HTTP API ask for it; the store goes there from key to key, newest first
and by id among those of one moment.

The service `notifications` is on by default; switched off, there are no routes, no JMAP capability and no worker.

## 8. Push

1. kernoid sends to a vendor push service or a relay only what the operator configured. Nothing is configured by
   default, and an installation MUST NOT contact any service it was not configured to contact.
2. Push to APNs and FCM is set up by each operator: with keys of their own (section 11) or through a relay of their
   choice (section 12).

## 9. Content of a notification

A notification says **that** something changed, not what: the JMAP `StateChange` of RFC 8620, 7.1 – account, type
and new state. The app then asks kernoid over its own connection. No content of a message, event or file passes
through a push service.

## 10. Push subscriptions: Web Push and UnifiedPush

JMAP `PushSubscription` (RFC 8620, 7.2) is the one way a device asks to be woken: a URL, the types it wants, an
expiry, and optionally `keys` to encrypt to (RFC 8291). Neither Web Push nor UnifiedPush needs a setting of the
operator: what a device registers, kernoid sends to.

- **Web Push** (RFC 8030): a browser's service worker subscribes at the browser's push service and registers the
  endpoint as a `PushSubscription`. kernoid identifies itself with VAPID (RFC 8292).
- **UnifiedPush:** an Android app gets an endpoint from the distributor the user chose and registers it the same
  way; UnifiedPush speaks Web Push.

### 10.1 Subscriptions

- `PushSubscription/get` and `/set` belong to the logged-in account, not to a JMAP account. `url` and `keys` are never
  returned; `verificationCode` only once it is set.
- **It belongs to the login it was made with** (RFC 8620, 7.2): a session, an application's login – all access tokens of
  one refresh token count as one –, an app password, or the account's password. `get` and `set` reach only the
  subscriptions of the same login; the others do not exist for it. It ends with that login: at a logout or when the
  session runs out, when the consent is withdrawn or the token revoked or not refreshed any more, when the app password
  is removed or the password is set anew, and when the login no longer is enough because a second factor is asked for
  (KPR 0003, 12). An access token of no login that lasts is refused (`forbidden`).
- A device that logs in anew registers again: a subscription of the account with the same `deviceClientId` and `url`
  takes the place of the one before, whatever login that was of.
- A subscription lives at most 7 days (`expires`; also the value given when none is asked for); setting it again
  renews it. An account has at most 50.
- The URL MUST be HTTPS to a public address and kernoid reaches it as KPR 0024, 9 says.
- `keys` are a P-256 point and a 16-byte authentication secret.
- kernoid sends the `PushVerification` at once. Until the device sets the code, nothing else is sent to the
  subscription.

### 10.2 Sending

- Every type with a JMAP state is pushed – mail, calendars, contacts, files, notifications (section 2) and, once there
  are methods for them, tasks –, in the account's own stores and those shared with it, directly or through a group.
- A subscription keeps what it was told last: per account and type the state (`push_subscriptions.sent`). On
  verification, these are the current ones.
- The worker (role `worker`) listens to changes, gathers them for two seconds and looks at the subscriptions of the
  account that changed and of those something of it is shared with. Each is sent one `StateChange` of the types it asked
  for that changed since it was told. Mail, calendars, tasks and contacts have one state (KPR 0004, 2); of them a type
  is told only if the journal has a change of it, so new mail does not wake an app for calendars. `EmailSubmission`,
  which is not in the journal, goes with changes of mail. At its start, and when it missed changes, the worker compares every
  subscription.
- The state of `EmailDelivery` is the inbox's next UID, which grows exactly when mail comes in. A change with it is sent
  with `Urgency: high`; for a shared mailbox it is told only to who may read its inbox.
- An account that comes into sight because something of it was shared is noted, and told of with its next change. One
  that is no longer shared is forgotten. An account that is not active, or has none of the services, is sent nothing.
- `Notification` is not part of this: a notice is pushed by itself, as its kind and the account's choices say.
- Nor is `TaskAlert`, an alert of a task that is due (KPR 0004, 15): it is sent at once with `Urgency: high`, by a job,
  to subscriptions that name no types or this one.
- What was told is noted with a conditional update before sending, so that with several workers each change is sent
  once; who loses reads the subscription again.
- Messages to subscriptions with `keys` are encrypted with `aes128gcm` (RFC 8291); a subscription without `keys` gets
  the JSON as it is.
- Messages are signed with the instance's VAPID key: ES256, made at first use, its private key sealed with the main
  key in `web_push_keys`. The session names the public key in the capability `https://kernoid.dev/jmap/web-push`
  (`applicationServerKey`). The VAPID `sub` is the instance's primary domain.
- When the push service cannot be reached or answers 408, 429 or 5xx, the subscription's noted states go back to what it was
  told before, and the account's subscriptions are looked at again after 5 seconds, doubling to at most ten minutes, up to
  ten times; what is still not told then goes out with the next change or start of the worker. A push of `Notification`
  that fails so is a failed delivery (section 2, 6).
- A push service answering 404 or 410 removes the subscription. Expired subscriptions are removed hourly,
  those whose login ended before anything else is sent to the account; whoever ends a login announces its account in the
  same transaction, so that this is at once.

**OPEN:** a store that changes all the time wakes a device every few seconds; whether changes other than new mail wait
longer is not decided.

### 10.3 The web app

With notifications switched on in the account, the web app registers its service worker (`/app/push-worker.js`,
scope `/app/`) and a subscription for `EmailDelivery`, `TaskAlert` and `Notification`, renewed at each start. The
service worker confirms the verification. When it is woken and no window of the app is in front, it asks kernoid over
JMAP with the session cookie: after mail for new unread mail in the inbox, to show sender and subject; after a notice
for the new unread ones that are not sealed; after an alert for the title of the task.

### 10.4 While an app is open

The event stream (`/jmap/eventsource`, RFC 8620, 7.3) and the WebSocket (`/jmap/ws`, RFC 8887) tell the same as 10.2, and
`Notification`, without a subscription:

- The first `StateChange` names the current state of every type the caller reaches; each later one only what moved. So
  nothing is missed after a break, and neither `Last-Event-ID` nor `pushState` is needed.
- `types` (the stream) and `dataTypes` (`WebSocketPushEnable`) limit it to the types named.
- An alert of a task that is due comes as a `TaskAlert` (KPR 0004, 15; on the stream the event `taskAlert`), after the
  first `StateChange`. The worker hands it over PostgreSQL's channel `kernoid_messages`, ids alone, in the transaction
  that takes the alert.
- What is shared with the caller is read again with each change and once a minute. An account that is deactivated or
  loses the services is hung up on.
- **A stream ends with the login it was opened with**: the session, the access token – also when it runs out: the app
  opens another with its next token – or the app password. A login that is ended is announced and its streams end at
  once; one that runs out is found within a minute. The WebSocket also looks before each request, and closes with the
  code 1008.
- When the server stops, streams end at once (the WebSocket with the code 1001), so that a restart waits for nobody and
  clients connect again.
- **Browser apps of another origin** cannot send `Authorization` with `EventSource` or `WebSocket`. They read the event
  stream with `fetch`, which can: the endpoint answers any origin, without cookies. A login in the URL – where logs and
  histories keep it – is not offered, nor a ticket for the WebSocket: it would carry nothing that `fetch` does not.

## 11. APNs and FCM with the operator's keys

APNs and FCM accept notifications only from the publisher of an app: APNs with a key of the developer team that owns
the app's bundle id, FCM with a service account of the app's Firebase project. A key works only for that publisher's
apps. An operator who wants push for apps without a relay builds the app under their own bundle id and project and
sets their own keys. Not implemented yet.

- `[push.apns]`: the key file (`.p8`), key id, team id, the bundle ids it covers, and whether to use the sandbox.
- `[push.fcm]`: the service account file and the project id.
- Both are off until set. Key files are read like TLS keys, never stored in the database.
- An app registers through the JMAP extension `https://kernoid.dev/jmap/push`: a `PushSubscription` that names its
  platform, its bundle id or Firebase project, and its device token instead of a URL. kernoid sends to APNs or FCM
  directly when its own keys cover that app.

## 12. The push relay

A **relay** passes notifications on to APNs or FCM for installations that do not hold the publisher's keys. It is
kernoid in the process role `push-relay`. Not implemented yet.

- The relay holds the publisher's keys (`[push.apns]`, `[push.fcm]`) and accepts notifications from the
  installations it lists, each with a secret of its own.
- An installation sends to a relay only if `[push.relay]` names it (URL and secret); there is no default. What its own
  keys cover goes directly, the rest to the relay; without either, devices of that kind get no push.
- A relay sees the installation, a device token and the content of section 9 – nothing else about the account.

## 13. Decisions

- Channels are the inbox, push and mail. Chat systems are reached by programs through webhooks or the API, not by a
  channel of kernoid's.
- A push carries no content (section 9), also not encrypted to the device: the app asks for it.

## Security considerations

- A program sends only to accounts of tenants that granted its project, only kinds it declared, within the limits of
  section 2.
- A notice's links MUST be `https` on a host among the redirect URIs of the program's applications.
- Texts are plain text; programs cannot send HTML. Mail's HTML is a fixed template with the text escaped.
- One-click unsubscribe tokens are random, stored as a hash, bound to account, program and kind, and switch off nothing
  but that kind's mail.
- No notice is made from an unauthenticated request.
- Embedded, recipients stay opaque; addresses come only from the program's `Recipients`.
- Sealed notices are opaque to the server; their mail reveals only program and kind.
- Notifications carry no content (section 9); push services and relays learn only that an account changed.
- Nothing but the verification is sent to a subscription before it is confirmed; its URL is bound by KPR 0024, 9.
- `url` and `keys` of a subscription are never returned to clients.
- A browser may show a notice of its own when a push arrives that the service worker answers without a notification
  (the verification, mail already read elsewhere).

## Open questions

- Which of kernoid's own notices (shares, invitations, security notices, quotas) use this.
- Whether a notice's actions may act without opening the program.
- The starting values (retention, limits) are not measured.
- The current terms of APNs and FCM, in particular whether a relay may hold a publisher's key for others.
- Whether a tenant may forbid push subscriptions.
- Verification of the web app's service worker in real browsers.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 8030 – Generic Event Delivery Using HTTP Push
- RFC 8058 – Signaling one-click functionality for list email headers.
- RFC 8291 – Message Encryption for Web Push
- RFC 8292 – Voluntary Application Server Identification (VAPID) for Web Push
- RFC 8620 – The JSON Meta Application Protocol (JMAP), 7.1, 7.2
- KPR 0001, KPR 0002, KPR 0003, KPR 0006, KPR 0012, KPR 0018, KPR 0021, KPR 0023
