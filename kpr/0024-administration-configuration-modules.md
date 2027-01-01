<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0024 – Administration, configuration and modules

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how an installation is configured, reached and administered: transport, the conventions of the
administration API, the catalogue of permissions, service accounts that administer, the first set-up, the configuration,
modules that connect kernoid to one particular outside service, and signed webhooks. Its last section is the registry of
the names kernoid defines: capabilities, scopes, token prefixes and problem types.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Transport and APIs

- **TLS:** kernoid serves HTTPS itself (`[http.tls]`, or certificates from an ACME CA) or runs behind a reverse proxy,
  whose forwarded headers it believes only from `trusted_proxies`. Mail protocols always use kernoid's own TLS.
- **ACME** (RFC 8555, account keys ES256): the worker orders certificates for every instance domain with the HTTP-01
  challenge. The account key, certificates and their keys (sealed with the main key), challenge answers and failed
  attempts live in PostgreSQL (`acme_accounts`, `tls_certificates`, `acme_challenges`, `acme_orders`), so every `api`
  process serves every certificate by SNI and answers every challenge; an advisory lock lets one worker order at a
  time. At most ten orders an hour; failures wait an hour, doubling up to a day; names for local use are not ordered, and
  take no other name's place. A renewal keeps the certificate's key, so that TLSA records stay true (KPR 0002, 10.5); a
  new key is made and shown first (`next_key_sealed`) and used only when the operator says so.
  The operator agrees to the CA's terms explicitly (`terms_agreed`).
- **Several workers:** every worker job is safe in more than one process – projection cursors with
  `FOR UPDATE SKIP LOCKED`, logout notifications leased, clean-up idempotent, key rotation and ACME behind
  session-level advisory locks.
- **APIs:** REST described by OpenAPI (`/openapi.json`) and GraphQL (`/graphql`), with the same operations and the same
  permission checks. Errors are problem details (RFC 9457). GraphQL queries are limited in depth and complexity.
- **One version of each API at a time.** Experimental API parts are marked as such and removed or stabilised within
  one minor version.

## 2. Modules

A module connects kernoid to one particular outside service (e.g. `clamav`, `jitsi`). Modules are compiled in and off
by default.

- **The installation** switches a module on in its configuration: `[modules.<name>]` with `enabled = true` and the
  module's settings in the same table. A module that is off has no routes and runs no jobs.
- **A tenant** switches on modules the installation offers (`tenant.module_enabled`, `tenant.module_disabled`, read
  model `tenant_modules`). `GET /v1/tenant/modules` lists them and whether the tenant uses each (needs
  `directory.read`; GraphQL `tenantModules`); `PUT /v1/tenant/modules/{module}` switches one (needs `tenant.manage`).
- **What a module is given:** the database, the event store, object storage, the check of a caller's session, and its
  own settings. It has a name of its own, checks its settings at the start, and MAY have routes – below
  `/modules/<name>/`, served by the role `api` – and jobs, run by the role `worker`. A module's routes check the
  caller and whether the tenant uses it themselves.
- **What a module may not do:** change another part's tables, or be needed by one. kernoid MUST run without it.

## 3. Webhooks

Outside services integrate from outside the process; no foreign code is loaded into it. A **webhook** tells an
administrator's service that an administration event happened. It carries no decision: kernoid never waits for one
before it answers.

**Subscriptions.** A subscription has a name, a URL, the event types it wants – some of section 10.6, or all (`*`) – and
whether it is on. It is owned

- by a **tenant** – then it hears of the tenant and of what the tenant owns, and needs `webhooks.manage` –, or
- by the **instance** – then it hears of the instance and of all its tenants, and needs `instance.manage`.

Each owner has at most 20. Subscriptions are set over REST (`/v1/webhooks`), GraphQL and the CLI, and are events of their
owner (`tenant.webhook_set`, `tenant.webhook_removed`, `tenant.webhook_secret_changed`, and the same with `instance.`).
The URL follows section 9. It may hold a secret of the receiver's, so the events name only its host, and reading subscriptions needs the permission that
changes them.

**State.** `on`; `off` – no events are collected, what was waiting stays –; or `failing`: kernoid gave the receiver up
(below). Only an administrator leaves `off` and `failing`, by switching the subscription on. `failing`, and `off` after a
`410`, is what kernoid found, not a decision, so neither is an event of the owner nor raises the subscription's version
(section 4).

**What is sent.** Only events of the types section 10.6 lists; an internal event no public type stands for is never sent.
A public type is versioned by its name; its fields are added to, never changed, and a receiver ignores what it does not
know. The body is JSON:

| Field | Holds |
|---|---|
| `type` | the public event type, `account.deactivated` |
| `timestamp` | when the event was recorded (RFC 3339, UTC) |
| `data` | `instance`; `tenant` (null for the instance's own events); `aggregate` (`type`, `id`); `sequence` in the aggregate; `actor` (an account's id, or null); `related`, a list of further objects the event is about (`type`, `id`), such as the account that joined a group |

The body holds ids and nothing else about a person: no name, address, value or secret. A receiver that needs more asks
the API with its own service account (section 6), and so sees only what that account may see. A body is at most 4 KiB.
So erasing a person (KPR 0020, 3.1) changes neither the deliveries nor the log. It sends `account.erased` with the
account's id: a receiver that keeps anything about the person under that id SHOULD erase it then; what it does is its own
operator's to answer for.

**Signature.** Deliveries follow *Standard Webhooks* 1.0.0, with its headers `webhook-id`, `webhook-timestamp` and
`webhook-signature`. It signs exactly what a receiver has to trust – the message's id, the time and the bytes of the
body – and receivers find libraries for it. HTTP Message Signatures (RFC 9421) sign any part of any message: sender
and receiver first have to agree on the covered components and on a digest of the body (RFC 9530), which a single,
fixed kind of message does not need.

- The scheme is `v1`: HMAC-SHA256 with a secret of the subscription, 32 random bytes, written `whsec_` and base64. It
  is shown once, when it is made, and kept sealed (KPR 0001, 6), since kernoid signs with it. The caller MAY choose it
  instead – 32 to 64 random bytes in the same form; what is short or evidently not random is refused –, and then no
  answer shows it.
- **Rotation.** A new secret replaces the current one, which goes on signing beside it for an overlap the caller chooses
  (24 hours if they do not say, at most 30 days, 0 to end it at once); until then the header carries both signatures. A
  subscription never has more than two secrets: another rotation ends the older one.
- `webhook-id` is derived from the event and stays the same over all attempts and when it is sent again.
  `webhook-timestamp` is the time of the attempt; a receiver SHOULD refuse one more than five minutes away from its
  clock.

**Delivery.**

- **Every event once.** Deliveries are written by a projection of the event store: in one transaction with the place up to
  which it has read, in the order of the events. So every recorded event a subscription wants is delivered or shown as
  failed, and none is queued twice. A subscription begins with the events after it was made.
- **At least once on the wire.** A receiver MUST take a `webhook-id` it has seen as delivered.
- **Order.** Deliveries of one subscription about one aggregate go out one after the other, in the order of `sequence`. An
  event that is being retried holds back only later ones of its aggregate. Across aggregates there is no order.
- The queue of KPR 0018 runs the sending: one job per subscription, up to eight aggregates at a time, so that a slow
  receiver holds back no other.
- A `2xx` answer within 15 seconds is success. Redirects are not followed. Everything else is retried with the backoff
  of KPR 0018, 2.3 (base 30 s, factor 4, at most 12 h, ten attempts – about two days); a longer `Retry-After` is honoured
  up to 12 hours. `410 Gone` switches the subscription off.
- **A dead receiver is left alone.** After five failures in a row, whatever the aggregate, the subscription as a whole
  waits by the same backoff and then tries one delivery.
- **Pause.** After its last attempt a delivery is `failed`. If the receiver took nothing since that event – or nothing for
  three days –, the subscription becomes `failing`: nothing is sent any more, events are still collected. The
  administrators who may change it get a notice (KPR 0019). Switched on, it goes on where it stopped.
- **Log.** The deliveries of a subscription are listed newest first, with type, state (`waiting`, `delivered`, `failed`),
  attempts, the last status and the kind of the last error – never what the receiver answered. Any that ended can be sent
  again, singly. After 30 days they are removed, those still waiting, too.
- **Test.** An administrator can send a `webhook.test` to a subscription; it takes the same way.

## 4. Conventions of the administration API

REST and GraphQL offer the same operations with the same checks; the REST names are used here.

- **Who.** A request carries a session, or an access token as section 6 says. A session cookie needs the header
  `kernoid-csrf` (KPR 0003, 11).
- **Which tenant.** A request acts on the caller's own tenant. Who holds an instance permission MAY name another tenant
  of the instance with the header `kernoid-tenant: <tenant id>`; the instance role then counts as the tenant permissions
  it gives (section 5). A tenant the caller may not see answers `404`, as if it did not exist.
- **Bodies** are JSON of at most 2 MiB; a request may take 30 seconds. Every response has
  an `x-request-id`, which the log carries too.
- **Imports** (`POST …/collections/{collection}/import`, `POST …/mail/mailboxes/{mailbox}/mbox`) take a file of up to
  128 MiB: what an export has at the most (KPR 0004, 20), written as text. That the caller may import there is settled
  before any of the body is read. A file over 2 MiB is held in memory within bounds: those that arrive at once share
  256 MiB, one at a time is worked on, a tenant has one under way (`429`), and one that finds no room within 30 seconds
  gets `503`, both with `retry-after`. One that stops arriving for 30 seconds is given up (`408`).
- **`PUT`** sets a state and MAY be repeated; `PATCH` changes only the members it names; `DELETE` of what is gone
  answers `404`.
- **Deleting for good** takes two steps where people or a whole organisation hang on it. An account of a person, a shared
  mailbox or a service (`DELETE /v1/accounts/{id}`, `/v1/service-accounts/{id}`) and a tenant
  (`DELETE /v1/instance/tenants/{id}`) can be deleted once they are **deactivated**, and are refused until then: that is the time to think
  again, so the deletion itself has none and cannot be undone.
  - It takes `accounts.manage` or `tenants.manage`, and every permission the account holds – for a tenant, those its
    accounts hold in the instance. Nobody deletes themselves or their own tenant; the last administrator, the tenant
    people register with, and whatever a hold covers (KPR 0020, 5.2; for a tenant, any hold in it) are `refused`. A tenant
    that holds active accounts, drives or projects is, too, unless the request says `with_content=true`.
  - Once accepted, the object does not exist: reading it, changing it and deleting it again answer `404`. Its addresses,
    usernames, contact address and domains are free for others in the same moment; its id is never used again.
  - What an account kept is erased as KPR 0020, 4.3 says, begun at once and without a grace period; the request can be
    read there. A tenant takes everything it owns with it: its accounts and drives, each erased the same way, groups,
    roles, projects, applications, webhooks, settings and limits, the encrypted spaces founded in it, and at last its
    keys. What was interrupted goes on.
  - Its events stay in the audit log, without what they said about people (KPR 0020, 2.3); names of tenants, groups,
    projects and domains are still in there.
- **One object by its id.** Whatever can be listed can be read by its id – a role held, an authorization or a grant by
  what it consists of: `/v1/roles/{role}/{kind}/{id}`. What a `POST` creates is
  answered whole, as reading it answers. What can be set can be read, with the permission to set it or, where that is
  not personal, `directory.read`: an account's username and contact address need `accounts.manage`.
- **Errors** are problem details (RFC 9457) with `type`, `title`, `status` and `detail`. `type` is always one of
  section 10.5, which says what each means, its status and its GraphQL code. A program decides by `type`, never by the
  texts. Internal details are only in the log.
- **What is at fault.** `errors` names the parts of the request that are. Each entry has `detail` and exactly one of
  `pointer` – a member of the body, as a JSON Pointer in a URI fragment (RFC 6901, 6): `#/members/3` –, `parameter` – of
  the path or the query, by its name in the API description – and `header`. It is there for a value that is not valid,
  for one that is taken and for a reference to something that does not exist. A `404` without `errors` is about the
  object the path addresses first, and `refused` never has them: it is about what the objects are like, not the request.
  Usually one part is named, the first found; a client MUST NOT take the others for good.
- **What is not known is refused.** A member of a request's body, or a parameter of its query, that the API description does
  not have is `malformed` and named in `errors`: a misspelt `secret` would otherwise be a secret nobody knows. Answers
  MAY get further members; a client MUST ignore those it does not know.
- **The API description** names for every operation who may call it, what it takes and every status it answers with.
- **GraphQL** says the same in `extensions`: `code`, `type`, `errors` (pointers name the arguments of the field, as
  GraphQL writes them: `#/displayName`), and `permission`, `service`, `policy` with `origin`, and `retryAfter` where section 10.5 has them.
- **Who may not, learns nothing.** The permission is checked before anything is looked up: without it the answer is
  `forbidden`, the same whether the object exists or not.

- **Paging.** A list takes `limit` (default 100, at most 500) and `cursor`, and answers `next`, the cursor of the next
  page, or null at the end. Order is by creation. A cursor is opaque, holds no secret and stays valid when objects are
  added or removed; what existed during the whole walk is returned exactly once. A `limit` out
  of range and a cursor kernoid did not make are refused, not corrected. The audit log and the mail queue are lists like
  the others; the audit log goes from the newest entry to the oldest.
- **Versions.** What an administrator reads and changes answers with an `ETag`. A change or removal MAY carry
  `If-Match`; if the thing is at none of the versions named, it is refused with `changed` (`412`) and nothing changes.
  `*` stands for any version of something that is there. The permission is checked first, the version in the
  transaction that writes. GraphQL has no such check.
  - The version is the sequence of the last event **that changed what is read** – not of the last event of the object it
    belongs to. So changes of different things never refuse each other.
  - *Objects*: tenants, accounts, groups, projects, applications, identity providers, drives, the instance and a request
    about what is kept of an account (KPR 0020, 4). Their version does not rise with the parts and settings below, nor
    with roles, grants and aliases given beside them.
  - *Parts* have versions of their own: a role of one's own, a mail domain, a project's role, its grant to a tenant,
    a grant on files, a webhook, a hold and a rule of retention (KPR 0020, 5), a block of an account's sending an
    administrator set (KPR 0021, 3.1) – one a limit set has none. Removed and made again, a part has a new version.
  - *Settings* too: the rules for logins, registration, encryption and each service, the language, quotas – the relay's too – and retention,
    a username, a contact address, the instance's registration tenant, the periods of requests and what people may ask for
    themselves (KPR 0020, 4.1), each
    limit (KPR 0021, 3.1). The retention of mail's Trash and Junk is one setting. One that was never set is at `"0"`, so
    that the first to set it can say that nobody did before.
  - What is only counted or follows from the time – how much of a limit is used, that a request is overdue – raises no
    version. What never changes – a version of a consent text, the record of an erasure – has none.
  - What is only there or not – a member, a role held, an authorization, an alias – has no version: setting it twice
    is the same, and it never refuses a neighbour. Built-in roles have none either, since nothing changes them.
  - A group shows its members and addresses, so they are part of its version: a new name based on an older list of
    members is refused. Adding or removing a member takes no `If-Match`, so two of those never refuse each other.
- **One request, one change.** A `PATCH` that names several members takes effect as a whole or not at all.
- **Idempotency.** A `POST` that creates something MAY carry `idempotency-key`, up to 128 visible ASCII characters, and
  then has at most 2 MiB, an import too. The
  first answer is kept for 24 hours per caller, tenant acted on and key, and given again for the same request, with the
  header `idempotent-replayed: true`; the same key with another request answers `409`, and so does one whose first
  request is still being worked on. Only what succeeded is kept – a request that failed may be sent again with its key.
  A secret that is shown once is not kept: the repeated answer is the object without it (the member is missing, in
  GraphQL it is null). A caller that must not lose one chooses it: an application's secret, a service account's
  (KPR 0023, 5) and a webhook's (section 3) MAY be part of the request, and the repeated answer then says all there is to know. Without that, the
  answer names the secret's `id`, by which the caller removes it and asks for another. The request itself is recognised
  by a hash under the main key (KPR 0001), since it may hold a secret or a password. Who asks is checked anew at every
  repetition. A request whose process died blocks its key for a minute; it may have taken effect, so a client that
  repeats it afterwards looks first whether the object is there. Whoever takes over a key that way is the only one who
  answers for it: what the first request still says, late, is not kept.
- **GraphQL** queries are limited in depth (16) and complexity (1000).

## 5. Permissions

A permission is a word of this catalogue. Roles are sets of permissions (KPR 0001, 7.4). Every operation names the one
it needs in the API description.

| Tenant permission | Lets |
|---|---|
| `directory.read` | read the tenant's accounts, groups, roles, projects and settings |
| `tenant.manage` | name and modules |
| `domains.manage` | claim, prove and remove domains |
| `policies.manage` | rules for logins, second factors, services, encryption and retention |
| `accounts.manage` | accounts, their services, mailboxes, collections, drives, and service accounts; how an account logs in and what it keeps only where it holds no permission the administrator lacks (KPR 0001, 7.4) |
| `groups.manage` | groups and their members |
| `roles.manage` | define roles, give and take them |
| `projects.manage` | projects, their roles and grants to other tenants |
| `applications.manage` | applications and their secrets; the tenant's keys as a SAML identity provider |
| `authorizations.manage` | give and take project roles; `kernoid.access.read` and `kernoid.access.email` only with `directory.read` (KPR 0001, 7.9) |
| `identity_providers.manage` | the tenant's external providers |
| `provisioning.manage` | SCIM tokens, and connected services with what is sent to them (KPR 0023, 9) |
| `tenant.notify.manage` | defaults and mandatory kinds of notices |
| `privacy.manage` | requests on someone's behalf, holds, retention, periods and consents (KPR 0020) |
| `webhooks.manage` | the tenant's webhooks (section 3) |

| Instance permission | Lets |
|---|---|
| `instance.read` | read the instance, its tenants and settings |
| `instance.manage` | name, domains, signing keys, instance-wide providers, services per tenant, the instance's webhooks |
| `tenants.manage` | create, change and deactivate tenants; mark their domains as proven |
| `instance_roles.manage` | define, give and take instance roles |

`instance_admin` holds every instance permission and, in every tenant, every tenant permission; `instance_auditor`
holds `instance.read` and, in every tenant, `directory.read`. How roles are given without
escalation is KPR 0001, 7.4.

## 6. Software that administers

A program that sets up tenants, accounts or applications – an infrastructure tool, a directory's import – uses a
**service account** (KPR 0023, 5), never a person's session. The rules for its instance roles and secrets hold.

- The scope **`urn:kernoid:admin`** asks the token endpoint for an access token to the administration API. It is given
  only to service accounts with the client credentials grant, never by a login or a consent, and stands alone: beside
  it a request may name only its restrictions, anything else is refused (`invalid_scope`), and the token is refused by
  every other interface – JMAP, WebDAV, CalDAV, CardDAV, SCIM, userinfo, the account's own settings.
- **Restrictions.** `urn:kernoid:admin:tenant:<tenant>`, once, confines the token to one tenant: it then has no
  instance permission. `urn:kernoid:admin:permission:<permission>`, repeated, confines it to the permissions named.
  A restriction takes away and never gives. Asking for a token that could do nothing is refused.
- **Rights are the account's roles**, looked up at each request – tenant roles for its tenant, instance roles for the
  instance. The scope gives none by itself. Taking a role away or deactivating the account works at once.
- An instance role MAY be given to a service account only by who holds `instance_roles.manage`. A service account that
  holds one, its own or a group's, MUST NOT have a secret without expiry or one that lives longer than a year (366
  days): giving the role, adding the account to the group and adding the secret are refused.
- The token (`ksa1.…`) is opaque, lives 15 minutes and is renewed by nothing: there is no refresh token, and it cannot
  be exchanged for another. It hangs on the secret it was issued for: removing the secret ends it at once, and so does
  revoking it (KPR 0023, 1). The account it belongs to may ask about it by introspection.
- **Second factors.** A service account has none, so the rule that requires one of people does not apply to it, in no
  tenant. The secret alone suffices because it is 256 random bits and not a password, the token lives minutes and does
  nothing else, and secrets of accounts with an instance role expire. A tenant that does not want this gives no roles
  to service accounts.
- It never adds a secret to its own account: who holds a secret cannot make it last longer. What else holds for
  people – no escalation, KPR 0001, 7.4 – holds for it.
- What needs a person's fresh login – the caller's own password, factors, sessions – is refused.
- Every change is an event with the service account as its actor, and so is in the audit log (KPR 0001, 4).
- A service account does not count as a last administrator (KPR 0001, 7.4): a person has to remain.

## 7. Bootstrap

`kernoid bootstrap` sets up an empty installation in one step: it creates an instance with its host, a tenant with its
domain, a first administrator and, if asked, a service account for software that administers. The administrator holds
`tenant_admin` and `instance_admin`, the service account `instance_admin`.

- It runs with the operator's access to the database, never over the network, and there is no default password and no
  unauthenticated set-up page.
- All of it happens in one transaction. Run again with the same host and domain it changes nothing and says what is
  there, so that it can stand in a deployment script. If only one of the two is there, or the domain is another
  instance's, it is refused: a bootstrap makes something new and does not change what others set up.
- The administrator gets a one-time link to set a password, valid 24 hours. The link and a service account's secret are
  written once to standard output or to a file only its owner can read (mode 0600), never to the log.
- The service account's secret lives a year unless a shorter time is asked for (section 6).
- A deployment that must store secrets before they are used MAY make them itself – the tokens of the link and of the
  service account (section 10.4, each with 32 random bytes in base64url) and the service account's id – and hand them
  over in files. kernoid then prints neither. Run again, an id or a secret that is not valid for the service account is
  refused, so that a deployment does not keep credentials nobody takes.
- The domain counts as proven by the operator's word.

## 8. Configuration

- An installation is configured by **one TOML file** (`--config` or `KERNOID_CONFIG`). `KERNOID__A__B` sets the key
  `a.b` over it; its value is read as TOML where it parses as such, else as text.
- **Unknown keys are errors**, and so is a table of a module or service this build does not have. kernoid refuses to
  start rather than run with a setting it did not understand.
- `kernoid check-config` checks and prints what was read, with secrets hidden. Secrets never appear in logs.
- **What belongs where:** the file holds what the operator decides for the whole installation – addresses, stores, keys,
  switches of services and modules, bounds. What an instance or a tenant decides is an event, set through the API.
- The main key and database logins MAY only be given in the file or the environment, never over the API.
- Every key is listed in `docs/configuration.md`. A key is renamed or removed only in a minor version, with the
  changelog saying what takes its place.

## 9. Outbound requests

Every request kernoid sends to a URL that someone else gave – a provider's, an application's logout address, a push
subscription, a status list, a webhook – goes through one client:

- only over HTTPS, and only to public addresses; checked for the URL, for every address DNS gives and for every
  redirect;
- with a time limit and a bound on the answer's size;
- `outbound.allow_private_networks` lifts both, HTTPS and public addresses, for the whole installation: for development
  and closed networks where the tenants are trusted with it;
- never through a proxy of the environment, behind which the address could not be checked – unless
  `outbound.trust_proxy` says so: then through that proxy by `CONNECT`, which MUST refuse names that lead to addresses
  which are not public. kernoid still sends only HTTPS and still refuses, in redirects too, a URL whose host is
  `localhost` or an address that is not public; hosts listed in `NO_PROXY` are reached directly and checked in full.

Certificates are checked against the system's root certificates and those of `outbound.ca_roots`, a private CA of the
operator. The same holds for whatever else the operator names in the configuration: object storage, the collector of
traces, the relays for mail. It does not hold for other domains' mail servers (KPR 0002, 10.4).

Where a document says "outbound requests", it means this section.

## 10. Registry

The names kernoid defines. A new one is added here first. Names are never used again for something else.

### 10.1 JMAP capabilities and properties

| Capability | Defined in |
|---|---|
| `https://kernoid.dev/jmap/file-links` | KPR 0005 |
| `https://kernoid.dev/jmap/file-versions` | KPR 0005 |
| `https://kernoid.dev/jmap/notifications` | KPR 0019, 5 |
| `https://kernoid.dev/jmap/openpgp` | KPR 0006, 4.3 |
| `https://kernoid.dev/jmap/space-vaults` | KPR 0006, 10 |
| `https://kernoid.dev/jmap/web-push` | KPR 0019, 10.2 |
| `https://kernoid.dev/jmap/push` | KPR 0019, 11 – **OPEN:** not built |

Properties kernoid adds to objects of the IETF's begin with `kernoid:` – `collectionKey`, `encrypted`, `encryptedSummary`,
`newEncrypted`, `newVault`, `space` (KPR 0006), `drive`, `trash` (KPR 0005),
`members` (KPR 0006, 10), `external` and `refIds` (KPR 0004, 20).

### 10.2 Scopes

| Scope | Gives |
|---|---|
| `openid`, `profile`, `email`, `offline_access` | as OpenID Connect defines them (KPR 0023, 1) |
| `mail` | IMAP and submission (KPR 0002, 11) |
| `urn:kernoid:data` | an account's data over JMAP, CalDAV, CardDAV and WebDAV, and its settings (KPR 0023, 1) |
| `urn:kernoid:data:tasks` | an account's tasks over JMAP (KPR 0004, 13.6) |
| `urn:kernoid:admin` | the administration API, for service accounts (section 6) |
| `urn:kernoid:admin:tenant:<tenant>`, `urn:kernoid:admin:permission:<permission>` | restrict such a token (section 6) |
| `urn:kernoid:project:id:<project>` | a token for a project (KPR 0023, 5) |
| `urn:kernoid:project:roles` | the claim with the project's roles (KPR 0001, 7.5) |
| `urn:kernoid:tenant:id:<tenant>`, `urn:kernoid:tenant:domain:<domain>` | the login of accounts of one tenant only (KPR 0001, 2) |

### 10.3 Claims and other names below `urn:kernoid:`

| Name | What |
|---|---|
| `urn:kernoid:tenant` | claim: the account's tenant |
| `urn:kernoid:project:roles` | claim: the account's roles in the project |
| `urn:kernoid:sync:<modseq>` | a WebDAV sync token (KPR 0004, 8.1) |
| `urn:kernoid:problem:<name>` | problem types (section 10.5) |

Project roles with a meaning to kernoid itself, for service accounts (KPR 0023, 5): `notify` (KPR 0019), `runner`
(KPR 0018), `kernoid.access.read` and `kernoid.access.email` (KPR 0001, 7.9). New ones begin with `kernoid.`.

### 10.4 Prefixes of secrets

A secret kernoid gives out begins with a prefix, so that scanners recognise a leaked one. Only its hash is kept.

| Prefix | Secret |
|---|---|
| `ks1.` | session (KPR 0003, 11) |
| `kdt1.` | known device (KPR 0003, 11) |
| `kac1.` | authorization code |
| `ksr1.` | an answer for a SAML application waiting for the browser (KPR 0023, 7.3) |
| `kat1.` | opaque access token |
| `krt1.` | refresh token |
| `kdc1.` | device code |
| `kcs1.` | secret of an application |
| `kss1.` | secret of a service account (KPR 0023, 5) |
| `ksa1.` | token of a service account that administers (section 6) |
| `kpl1.` | one-time link to set a password (KPR 0001, 3.1) |
| `kscim1.` | SCIM token (KPR 0023, 3) |
| `kvp1.` | a transaction of the credentials verifier (KPR 0022) |
| `whsec_` | webhook secret (section 3), the prefix of Standard Webhooks; kept sealed, since kernoid signs with it |

App passwords have no prefix: people type them.

### 10.5 Problem types

Each is `urn:kernoid:problem:<name>`. A type is never used for something else; a new kind of problem gets a new one, and a
client takes one it does not know by its status. The GraphQL code is coarser and stays with its type.

| Name | Status | GraphQL code | Means |
|---|---|---|---|
| `invalid` | 400 | `BAD_REQUEST` | what `errors` names is not acceptable |
| `refused` | 400 | `BAD_REQUEST` | a rule refuses it as things are: the last administrator, a role somebody holds |
| `verification-failed` | 400 | `BAD_REQUEST` | the proof of a domain or an address was not found |
| `malformed` | 400, 415, 422 | – | not JSON, or not of the form the API description gives |
| `unauthenticated` | 401 | `UNAUTHENTICATED` | no valid login |
| `login-required` | 401 | `LOGIN_REQUIRED` | a fresh login is needed |
| `mfa-required` | 401 | `MFA_REQUIRED` | a second factor is needed |
| `consent-required` | 403 | `CONSENT_REQUIRED` | the person has to agree first |
| `confirmation-required` | 403 | `CONFIRMATION_REQUIRED` | the person has to confirm a login whose answer goes to a program on their device (KPR 0023, 1) |
| `forbidden` | 403 | `FORBIDDEN` | not allowed; the permission missing, if it is one, is in `permission` |
| `policy` | 403 | `POLICY` | the administration does not allow it: `policy` names the rule, `origin` the level that set it (KPR 0027, 4) |
| `own-erasure-off` | 403 | `FORBIDDEN` | the tenant does not let its people ask for their own erasure; its administrators are the ones to ask (KPR 0020, 4.1) |
| `account-deactivated` | 403 | `FORBIDDEN` | the login is right, the account or its tenant deactivated |
| `csrf` | 403 | – | the cookie came without the header `kernoid-csrf` or from another origin |
| `not-found` | 404 | `NOT_FOUND` | does not exist, or not where the caller may look |
| `unknown-path` | 404 | – | nothing is served at this path |
| `unknown-instance` | 404 | `NOT_FOUND` | the host is no instance's |
| `service-off` | 404 | `SERVICE_OFF` | the installation does not run the service in `service` (KPR 0008, 4) |
| `method-not-allowed` | 405 | – | the path does not take this method; `Allow` lists those it takes |
| `timeout` | 408 | – | the request took too long |
| `exists` | 409 | `CONFLICT` | exists already, or the name, address or domain is taken |
| `idempotency-key-reused` | 409 | `CONFLICT` | the idempotency key was that of another request |
| `idempotency-in-progress` | 409 | `CONFLICT` | the first request with the key is still worked on; `Retry-After` |
| `changed` | 412 | `CHANGED` | the object is no longer at a version `If-Match` names |
| `too-large` | 413 | `TOO_LARGE` | the request is too large |
| `too-many-attempts` | 429 | `TOO_MANY_ATTEMPTS` | over a limit; `Retry-After` (GraphQL `retryAfter`) says when to come back |
| `internal` | 500 | – | kernoid failed; the log has why, by the `x-request-id` |
| `unavailable` | 503 | `UNAVAILABLE` | a store is not reachable |

The token endpoints answer as OAuth 2.0 prescribes and JMAP with the types of its own registry, not with these.

### 10.6 Public event types

The types webhooks carry (section 3). `changed` stands for every change of the object that has no type of its own: a
receiver reads the object again. What happens to an account's own logins, sessions, keys and shares is not public.

| Type | Aggregate | `related` |
|---|---|---|
| `account.added`, `account.changed`, `account.deactivated`, `account.reactivated`, `account.erased`, `account.removed` | account | |
| `service_account.added`, `service_account.secret_added`, `service_account.secret_removed` | account | |
| `group.added`, `group.changed`, `group.removed` | group | |
| `group.member_added`, `group.member_removed` | group | the account |
| `domain.added`, `domain.verified`, `domain.removed` | tenant | |
| `role.granted`, `role.revoked` | tenant or instance | the account or group |
| `project.added`, `project.changed`, `project.removed` | project | |
| `authorization.granted`, `authorization.revoked` | authorization | the project, the account or group |
| `application.added`, `application.changed`, `application.deactivated`, `application.reactivated`, `application.removed` | application | |
| `tenant.added`, `tenant.changed`, `tenant.deactivated`, `tenant.reactivated`, `tenant.removed` | tenant | |
| `instance.changed` | instance | |
| `webhook.test` | webhook | |

A service account is an account: that it was deactivated is `account.deactivated`. A deleted account is `account.erased`,
a deleted drive `account.removed`. Of a deleted tenant the instance's webhooks hear – the tenant's own go with it –: first
`tenant.removed`, then `account.erased` for each account as it is erased.

### 10.7 Headers and cookies

`kernoid-tenant`, `idempotency-key` and `idempotent-replayed` (section 4), `kernoid-csrf` (KPR 0003, 11), `kernoid-session` (KPR 0012, 14), the cookie
`__Host-kernoid-session` (KPR 0003, 11), `__Host-kernoid-saml` (KPR 0023, 7.3).

## Security considerations

- Outbound requests (section 9) are bound against server-side request forgery.
- A webhook's body is worthless to who intercepts it: it names ids. Its signature protects the receiver against forged
  events, not kernoid; a leaked secret lets others forge events to that receiver only.
- A subscription is a probe into the network for who may set one: what section 9 allows is checked when it is set and at
  every attempt, no redirect is followed, and the log shows a status and a kind of error, never the answer.
- An administering service account is as powerful as its roles. Expiring secrets, the scope that stands alone and the
  audit log bound what a leaked secret does; a role for one tenant is preferred over an instance role, and a token
  restricted to what a task needs over one that is not.
- **What lasts beyond a leaked secret.** Who holds both `accounts.manage` and `roles.manage` can create another account
  and give it the roles they hold; removing the leaked secret does not undo that. The audit log names what the account
  did (`account:<id>`); after a leak it is read, not only the secret replaced. Software that need not give roles gets no
  `roles.manage`.
- Permissions, last administrators and versions are checked in the transaction that writes, under one lock per
  instance: neither two requests at once nor a role taken away meanwhile gets around them.
- Kept answers (idempotency) hold what the caller was shown, without secrets, for a day. They are found only by the
  account that asked, for the tenant it asked for, and only while it may administer there.
- `kernoid-tenant` gives no right; it only says where the caller's rights are used.
- Bootstrap is for who already holds the database and the main key.

## Open questions

- Whether a subscription may want the events of single projects or applications only.

## References

- RFC 8555 – ACME
- RFC 9421 – HTTP Message Signatures; RFC 9530 – Digest Fields (informative)
- RFC 9457 – Problem Details for HTTP APIs; RFC 6901 – JSON Pointer
- Standard Webhooks 1.0.0
- RFC 3339 – Date and Time on the Internet
- KPR 0001, KPR 0002, KPR 0003, KPR 0004, KPR 0005, KPR 0006, KPR 0012, KPR 0018, KPR 0019, KPR 0020, KPR 0022, KPR 0023
