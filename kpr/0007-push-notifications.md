<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0007 – Push notifications

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how kernoid wakes a device that holds no connection to it when something changed: browsers
(Web Push), Android (UnifiedPush, Firebase Cloud Messaging) and iOS (Apple Push Notification service). It defines
what a notification carries, the JMAP push subscriptions devices register, the operator's settings for vendor push
services, and the push relay. An app that is open needs none of this: it hears changes over JMAP's EventSource or
WebSocket or IMAP `IDLE` (KPR 0002, 11).

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Principles

1. kernoid sends to a vendor push service or a relay only what the operator configured. Nothing is configured by
   default, and an installation MUST NOT contact any service it was not configured to contact.
2. Push to APNs and FCM is set up by each operator: with keys of their own (section 4) or through a relay of their
   choice (section 5).

## 2. Content of a notification

A notification says **that** something changed, not what: the JMAP `StateChange` of RFC 8620, 7.1 – account, type
and new state. The app then asks kernoid over its own connection. No content of a message, event or file passes
through a push service.

## 3. Push subscriptions: Web Push and UnifiedPush

JMAP `PushSubscription` (RFC 8620, 7.2) is the one way a device asks to be woken: a URL, the types it wants, an
expiry, and optionally `keys` to encrypt to (RFC 8291). Neither Web Push nor UnifiedPush needs a setting of the
operator: what a device registers, kernoid sends to.

- **Web Push** (RFC 8030): a browser's service worker subscribes at the browser's push service and registers the
  endpoint as a `PushSubscription`. kernoid identifies itself with VAPID (RFC 8292).
- **UnifiedPush:** an Android app gets an endpoint from the distributor the user chose and registers it the same
  way; UnifiedPush speaks Web Push.

### 3.1 Subscriptions

- `PushSubscription/get` and `/set` belong to the logged-in account, not to a JMAP account. `url` and `keys` are never
  returned; `verificationCode` only once it is set.
- A subscription lives at most 7 days (`expires`; also the value given when none is asked for); setting it again
  renews it. An account has at most 50.
- The URL MUST be HTTPS to a public address and is reached through the outbound client (KPR 0001, 7.7). Plain HTTP is
  accepted only where `outbound.allow_private_networks` is set.
- `keys` are a P-256 point and a 16-byte authentication secret.
- kernoid sends the `PushVerification` at once. Until the device sets the code, nothing else is sent to the
  subscription.

### 3.2 Sending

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

Every type with a JMAP state is pushed – mail, calendars, contacts, files, notifications (KPR 0019, 2), in the
account's own stores and those shared with it. **OPEN:** only the own store's mail types and `Notification` are pushed
yet.

### 3.3 The web app

With notifications switched on in the account, the web app registers its service worker (`/app/push-worker.js`,
scope `/app/`) and a subscription for `EmailDelivery`, renewed at each start. The service worker confirms the
verification. When mail arrived and no window of the app is in front, it asks kernoid over JMAP with the session
cookie for new unread mail in the inbox and shows sender and subject.

## 4. APNs and FCM with the operator's keys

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

## 5. The push relay

A **relay** passes notifications on to APNs or FCM for installations that do not hold the publisher's keys. It is
kernoid in the process role `push-relay`. Not implemented yet.

- The relay holds the publisher's keys (`[push.apns]`, `[push.fcm]`) and accepts notifications from the
  installations it lists, each with a secret of its own.
- An installation sends to a relay only if `[push.relay]` names it (URL and secret); there is no default. What its own
  keys cover goes directly, the rest to the relay; without either, devices of that kind get no push.
- A relay sees the installation, a device token and the content of section 2 – nothing else about the account.

## Security considerations

- Notifications carry no content (section 2); push services and relays learn only that an account changed.
- Subscription URLs are reached only over HTTPS to public addresses, after verification, so that a subscription
  cannot make kernoid send requests into private networks.
- `url` and `keys` of a subscription are never returned to clients.
- A browser may show a notice of its own when a push arrives that the service worker answers without a notification
  (the verification, mail already read elsewhere).

## Open questions

- The current terms of APNs and FCM, in particular whether a relay may hold a publisher's key for others.
- Notifications that show sender and subject on a locked device before the app runs, encrypted for the device (as
  RFC 8291) – with end-to-end encrypted mail (KPR 0006) the device decrypts the summary itself.
- The exact form of the JMAP extension `https://kernoid.dev/jmap/push` (section 4).
- Registration of installations at a relay and limits per installation (section 5).
- Whether a tenant may forbid push subscriptions.
- Verification of the web app's service worker in real browsers.

## References

- RFC 8030 – Generic Event Delivery Using HTTP Push
- RFC 8291 – Message Encryption for Web Push
- RFC 8292 – Voluntary Application Server Identification (VAPID) for Web Push
- RFC 8620 – The JSON Meta Application Protocol (JMAP), 7.1, 7.2
- KPR 0001 – Data and event model
- KPR 0002 – Mail data model
- KPR 0006 – End-to-end and post-quantum encryption
