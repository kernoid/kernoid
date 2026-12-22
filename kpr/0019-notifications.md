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

A tenant MAY make a kind **mandatory**: the account sees it but cannot switch its channels off.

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
   over its own connection.
5. **Mail:** through the server's mail queue where it keeps mail, otherwise through the configured notification relay;
   without a configured sender address (`mail.notification_from`) there is no mail channel. Mail is written as text
   and HTML. It carries `List-Unsubscribe` and `List-Unsubscribe-Post` (RFC 8058), which switch off that kind's mail
   with one click; security kinds carry neither. A collected mail groups notices by program and kind and uses the group
   texts. A tenant MAY switch off texts in mail; mail then names only the program and the group text and links to the
   inbox.
6. **The worker** takes due deliveries with `FOR UPDATE SKIP LOCKED`, one per transaction, and a recipient's
   collection together, so that several processes send each once. A failed delivery is retried five times, waiting 2,
   4, 8 … minutes; then it is marked `undelivered` in the inbox.
7. **Limits per recipient**, counted from the stored notices and deliveries:
   - at most 20 mails an hour outside security kinds; the rest move into the next collection;
   - at most 500 notices per program and recipient a day; beyond that, a program's notices are refused with a problem
     the program sees.

## 3. Rust interface

```rust
impl Notify {
    pub async fn declare(&self, program: &ProgramId, kinds: &[KindSpec]) -> Result<(), NotifyError>;
    pub async fn send(&self, tx: &mut PgConnection, notice: NewNotice) -> Result<NoticeId, NotifyError>;
    pub async fn inbox(&self, recipient: &Recipient, query: InboxQuery) -> Result<Page<Notice>, NotifyError>;
    pub async fn mark(&self, recipient: &Recipient, ids: &[NoticeId], state: Mark) -> Result<(), NotifyError>;
    pub async fn preferences(&self, recipient: &Recipient) -> Result<Preferences, NotifyError>;
    pub async fn set_preference(&self, recipient: &Recipient, p: PreferenceChange) -> Result<(), NotifyError>;
}

/// Pure: what happens to a notice now.
pub fn decide(notice: &NoticeHead, prefs: &Effective, now: jiff::Timestamp) -> Plan;
```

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
- **Tenant administrators**: defaults and mandatory kinds at `/v1/tenant/notify…`, read with `directory.read`, set with
  `tenant.notify.manage` as the event `tenant.notify_default_set`.
- **One-click unsubscribe**: `/notify/unsubscribe/{token}` (RFC 8058).

Everything is available in GraphQL as well.

## 5. JMAP

The capability `https://kernoid.dev/jmap/notifications` gives `Notification/get`, `/changes`, `/query`, `/queryChanges`
and `/set`. `/set` may only change `isRead` and `isArchived`, and destroy. `/queryChanges` answers
`cannotCalculateChanges`. The state is the inbox's modseq.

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
| `notify_kinds` | program, kind, specification |
| `notify_recipients` | the inbox's modseq per recipient |
| `notify_notices` | the fields of section 1; content sealed at rest, or the sealed bytes as they came |
| `notify_destroyed` | destroyed notices, for `/changes` |
| `notify_deliveries` | notice, channel, state, when |
| `notify_preferences` | scope, program, kind, setting |
| `notify_unsubscribe` | one-click tokens by their SHA-256 |

Notices leave after `expires`, or 90 days after they were archived (a setting per tenant). Every change `NOTIFY`s the
channel the JMAP push stream listens on.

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
- A subscription lives at most 7 days (`expires`; also the value given when none is asked for); setting it again
  renews it. An account has at most 50.
- The URL MUST be HTTPS to a public address and is reached through the outbound client (KPR 0023, 2). Plain HTTP is
  accepted only where `outbound.allow_private_networks` is set.
- `keys` are a P-256 point and a 16-byte authentication secret.
- kernoid sends the `PushVerification` at once. Until the device sets the code, nothing else is sent to the
  subscription.

### 10.2 Sending

- On verification, the mail store's state and the inbox's next UID are recorded.
- The worker (role `worker`) listens to changes of mail stores, gathers them for two seconds and sends each verified
  subscription a `StateChange` of the mail types it asked for. `EmailDelivery` is included exactly when the inbox's
  next UID grew, and sent with `Urgency: high`.
- A subscription is claimed with a conditional update before sending, so that with several workers each change is
  sent once.
- Messages to subscriptions with `keys` are encrypted with `aes128gcm` (RFC 8291); a subscription without `keys` gets
  the JSON as it is.
- Messages are signed with the instance's VAPID key: ES256, made at first use, its private key sealed with the main
  key in `web_push_keys`. The session names the public key in the capability `https://kernoid.dev/jmap/web-push`
  (`applicationServerKey`). The VAPID `sub` is the instance's primary domain.
- A push service answering 404 or 410 removes the subscription. Expired subscriptions are removed hourly.

Every type with a JMAP state is pushed – mail, calendars, contacts, files, notifications (section 2), in the
account's own stores and those shared with it. **OPEN:** only the own store's mail types and `Notification` are pushed
yet.

### 10.3 The web app

With notifications switched on in the account, the web app registers its service worker (`/app/push-worker.js`,
scope `/app/`) and a subscription for `EmailDelivery`, renewed at each start. The service worker confirms the
verification. When mail arrived and no window of the app is in front, it asks kernoid over JMAP with the session
cookie for new unread mail in the inbox and shows sender and subject.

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
- Subscription URLs are reached only over HTTPS to public addresses, after verification, so that a subscription
  cannot make kernoid send requests into private networks.
- `url` and `keys` of a subscription are never returned to clients.
- A browser may show a notice of its own when a push arrives that the service worker answers without a notification
  (the verification, mail already read elsewhere).

## Open questions

- Content in a push encrypted to the device (RFC 8291) instead of none.
- Opening sealed notices in the SDK, the web app's service worker and the apps; the inbox and preferences in the
  clients.
- Moving delivery onto the job queue (KPR 0018) and the limits onto meters (KPR 0021).
- Moving the pure `decide` into the kit for decisions on a device.
- Switching the service per tenant.
- Migrations of their own for embedded use.
- Which of kernoid's own notices (shares, invitations, security notices, quotas) use this.
- Matrix as a channel.
- Whether a notice's actions may act without opening the program.
- The starting values (retention, limits) are not measured.
- The current terms of APNs and FCM, in particular whether a relay may hold a publisher's key for others.
- Notifications that show sender and subject on a locked device before the app runs, encrypted for the device (as
  RFC 8291) – with end-to-end encrypted mail (KPR 0006) the device decrypts the summary itself.
- The exact form of the JMAP extension `https://kernoid.dev/jmap/push` (section 11).
- Registration of installations at a relay and limits per installation (section 12).
- Whether a tenant may forbid push subscriptions.
- Verification of the web app's service worker in real browsers.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 8030 – Generic Event Delivery Using HTTP Push
- RFC 8058 – Signaling one-click functionality for list email headers.
- RFC 8291 – Message encryption for Web Push.
- RFC 8291 – Message Encryption for Web Push
- RFC 8292 – Voluntary Application Server Identification (VAPID) for Web Push
- RFC 8620 – JMAP core.
- RFC 8620 – The JSON Meta Application Protocol (JMAP), 7.1, 7.2
- KPR 0001, KPR 0002, KPR 0003, KPR 0006, KPR 0012, KPR 0018, KPR 0021, KPR 0023
