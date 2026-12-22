<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0001 – Data and event model

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines the objects kernoid is built from – installations, instances, tenants and their aggregates –,
how identity and administration are stored as events, how a request finds its instance and tenant, and the rules
that follow for consistency, keys, login, sessions, OpenID Connect, second factors, roles, projects, external
identity providers, provisioning, transport and APIs. Content (mail, calendars, files) is data, not events; its
documents build on this one.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Levels: installation, instance, tenant

| Level | Is | Holds | Administered by |
|---|---|---|---|
| **Installation** | one deployment: the processes, PostgreSQL, object storage | instances | the operator (configuration, `kernoid` CLI) |
| **Instance** | one identity provider with its own domains and issuer | tenants, instance-wide defaults and policies, OIDC signing keys | instance administrators |
| **Tenant** | an organisation | its mail domains, accounts, groups, shared mailboxes, drives, resources, service accounts, roles, projects, applications, module switches | tenant administrators |

An installation usually has one instance, created at setup. Several instances in one installation each have their
own domains, issuer and administrators. An account may be login, mailbox and owner of files at the same time; it need
not be (KPR 0003).

**Access across tenants:** an application belongs to one tenant, in one of its projects. A tenant can grant a project
with chosen roles to another tenant of the same instance, whose administrators assign those roles to their own
accounts (7.5). Nothing crosses instances.

## 2. Finding instance and tenant

- **Instance – by host.** Each instance has one or more domains. The host a request asked for selects the instance;
  an unknown host gets `404`; there is no fallback instance. The host is taken from the connection, or from
  `Forwarded` / `X-Forwarded-Host` **only if the connection comes from a configured trusted proxy**
  (`http.trusted_proxies`). Links kernoid sends (invitations, notices) are built from the instance's configured
  domain, never from the request.
- **Tenant – by address.** A native address names its tenant by its domain: `alice@example.org` belongs to the tenant
  that owns `example.org`. Other logins – a username, a verified contact address, a linked provider – find the account,
  and with it its tenant, within the instance (KPR 0003). Mail follows the domain rule (recipient domain for SMTP,
  login name for IMAP and JMAP).
- **Domain verification.** Any tenant may claim a domain; it is used only once verified by a DNS TXT record
  `_kernoid-challenge.<domain>` with the value `kernoid-verification=<token>`. **One tenant in the whole installation**
  can have a domain verified, because incoming mail reaches the installation and must find exactly one recipient. A
  verified domain stays with its tenant until that tenant removes it.
- **Hints at login.** Applications may restrict a login to a tenant with the scopes `urn:kernoid:tenant:id:{id}` and
  `urn:kernoid:tenant:domain:{domain}`; a login outside that tenant is refused.

## 3. Objects (aggregates)

| Aggregate | Scope | Notes |
|---|---|---|
| `instance` | installation | domains, defaults, policies |
| `tenant` | instance | name, active state, mail domains (claimed, verified), module switches, policies, cross-tenant grants |
| `account` | tenant | the id; logins (primary address and aliases, username, verified contact address, links – KPR 0003), display name, active state, services; credentials apart (3.1); who may use its mail (KPR 0002) |
| `group` | tenant | members and addresses; distribution list (KPR 0002) and grantee of grants on mailboxes, calendars, address books and files (KPR 0002, KPR 0004, KPR 0005). A group owns no store |
| `shared_mailbox` | tenant | an account of the kind `shared` (`account.shared_added`): addresses and mail without a person and without any login (KPR 0002) |
| `drive` | tenant | an account of the kind `drive` (`account.drive_added`): a file store of the tenant without address or login, reached through grants (KPR 0005) |
| `service_account` | tenant | an account of the kind `service`: secrets instead of a login, for software (KPR 0003) |
| `resource` | tenant | room or device with address and calendar. Not implemented yet |
| `role` | tenant | permissions for administration – built in or the tenant's own – as tenant events; instance roles as instance events (7.4). Access to mail is granted per store and mailbox (KPR 0002) |
| `project` | tenant | applications, the roles they know, settings (7.5) |
| `authorization` | tenant | the project roles of one account or group in one project (7.5) |
| `application` | tenant | OIDC or SAML client, in a project |
| `identity_provider` | tenant or instance | an external OpenID or SAML provider (7.7) |

Not in events: **key material** (tenant keys, OIDC signing keys, secrets) lives in its own tables, encrypted, so that
it can be rotated and destroyed. **Mail, calendar and file content** is data: structure in PostgreSQL, content in
object storage (KPR 0002, KPR 0004, KPR 0005).

- **Identifiers:** aggregates are identified by UUIDv7. Addresses and names are attributes, never identifiers.
- **Instance and owner of events:** every event carries `instance_id` – the partition every query filters by – and an
  `owner`: the tenant the aggregate belongs to, or the instance for instance-wide aggregates. An aggregate keeps its
  owner; an event naming another owner is refused.
- **Domain names** are stored lower case without a trailing dot; internationalised names in their ASCII form
  (`xn--…`), so that two spellings of one name cannot both be registered.
- **Addresses:** `local@domain`, lower case; the local part has letters, digits and `.`, `_`, `-`. `+` is reserved for
  subaddresses: `alice+news@example.org` is delivered to `alice@example.org`, and nobody can register an address that
  reads like someone else's. Every address – primary or alias – is on a domain the tenant has verified and belongs to
  **one account or group in the whole installation**. A domain cannot be removed from a tenant while addresses use it.

### 3.1 Accounts and passwords

- An account is its id. It logs in with any login of KPR 0003; an account without an address of its tenant is external
  and has no mailbox. An alias can become the primary address; the former one stays as an alias.
- A login is checked **at the instance it happens at**: an account of another instance does not log in there.
- **Password hashes are credentials, not events.** They live in `account_passwords`, written in the transaction of
  the event `account.password_changed`, which carries no hash.
- Argon2id with at least 19 MiB, 2 passes and 1 lane, stored as PHC strings; a hash made with other parameters is
  replaced at the next successful login. Passwords have at least 12 characters and at most 1024 bytes.
- A failed login says only that **login name or password are wrong**: an unknown name, a wrong password, an account
  without password and an account of another instance give the same answer in the same time (an unknown name is
  checked against a dummy hash). That an account or its tenant is deactivated is said only after the right password.
- Failed attempts are limited (7.1).

### 3.2 Modules

A module connects kernoid to one particular outside service (e.g. `clamav`, `jitsi`). Modules are compiled in and off
by default.

- **The installation** switches a module on in its configuration: `[modules.<name>]` with `enabled = true` and the
  module's settings in the same table. A module that is off has no routes and runs no jobs.
- **A tenant** switches on modules the installation offers (`tenant.module_enabled`, `tenant.module_disabled`, read
  model `tenant_modules`). `GET /v1/tenant/modules` lists them and whether the tenant uses each (needs
  `directory.read`; GraphQL `tenantModules`); `PUT /v1/tenant/modules/{module}` switches one (needs `tenant.manage`).

## 4. Events

- **Names** are `<aggregate>.<past tense>`: `account.added`, `group.member_added`. An event says what happened, not
  what was requested.
- **Payloads are versioned** per event type (`revision`). A changed payload gets a new revision; older revisions are
  read by upcasting. Stored events are not rewritten, except to seal erasable members (KPR 0020).
- **Creator** is the account, service account, token or `system` that caused the event; with the event's time it is
  the audit log.
- **Internal and public events are separate.** Integrations (section 8) receive a curated, versioned set of public
  events derived from the internal ones, so that the internal model can change without breaking them.
- **No events from unauthenticated requests.** What an anonymous caller can trigger (failed logins, throttling) is
  counted in tables.

## 5. Consistency

Commands load an aggregate, decide on new events against its state and append them with the expected sequence; a
concurrent change makes the command decide again.

Read models come in two kinds:

- **Inline**, in the transaction of the append: everything that decides a login or a permission – login names,
  credentials, sessions, role assignments, domain and instance lookups – and every **uniqueness rule** (an address, a
  domain, a login name exists once), enforced by `UNIQUE` constraints. A read right after a write sees it.
- **Asynchronous projections** for everything else (lists, search, statistics), kept current by the projection runner;
  they may lag briefly. A projection moves its cursor in the same transaction as its writes.

**Ordering for readers:** events are ordered by transaction id and position; a reader is handed only events of
transactions older than the oldest one still running (`pg_snapshot_xmin`). No locks are needed between writers and
readers.

## 6. Keys

- **Content keys** per tenant, wrapped by the main key; both rotate (`kernoid keys rotate`, `kernoid keys rewrap`).
- **OIDC signing keys** per instance with the states *initial → active → inactive → removed*: a new key is published
  before it signs; an old one stays published until the tokens it signed have expired (7.2).
- **Secrets** kernoid must read again (SMTP relay passwords, IdP client secrets, action signing keys) are encrypted with
  keys per purpose under the main key, each purpose with one key for new data and older ones for reading; rotation
  adds a key.
- **Passwords** are stored only as Argon2id hashes, apart from the events (3.1).

## 7. Login, sessions and the web app

- The login runs on a **session API**: an OIDC or SAML request is parked as an **auth request**; a login UI creates a
  session and adds checks to it (account, password, passkey, TOTP, recovery code, external provider); then it
  finishes the auth request with the session, and the browser goes to the callback. Any login UI may do this; kernoid
  ships its own (7.6).
- **Sessions always expire:** each has a lifetime – the one the login asks for, 8 hours by default, at most 30 days.

### 7.1 Sessions

- A session is created **only after a successful check** (`POST /v1/sessions` with a login name – KPR 0003 – and
  password; GraphQL `createSession`), so requests without valid credentials never write events. The events
  `session.created` and `session.terminated` are owned by the account's tenant.
- The **token** `ks1.<session id>.<secret>` (256-bit secret) is shown once and sent as `Authorization: Bearer`. Only
  its SHA-256 is stored, in `sessions`, never in an event; the prefix lets secret scanners recognise leaked tokens.
- **Lifetime** 8 hours unless asked otherwise, at most 30 days. A session stops working when its account or tenant is
  deactivated. Ended and expired sessions are removed by the worker a day later.
- **Failed attempts** are counted in a table: per login name as typed (5 per 15 minutes) – whether it exists or not –
  and per client address (50 per 15 minutes). Above a limit, attempts are refused with `429` and `Retry-After` before
  the password is checked; a success clears the count of the name.
- Every failure that could tell whether an account exists is `401` with the same text; `403` only after the right
  password (deactivated); an invalid or expired token is `401` with `WWW-Authenticate: Bearer`.
- **Known devices:** a successful password login answers with a device token (`kdt1.…`, stored as SHA-256 in
  `known_devices`, bound to the login name as typed, valid a year from its last use). Sent with the next login, it
  makes failures count against the device instead of the name, and the device is throttled after five failures. A
  token of another name, an unknown or an expired one counts as none. Passkey logins are not limited per name.

### 7.2 OpenID Connect

- **Applications** are OpenID Connect clients of one tenant: *confidential* (a secret, shown once, stored as SHA-256)
  or *public* (no secret). Redirect URIs are matched exactly, except that a loopback redirect over `http` matches on
  any port (RFC 8252, 7.3). Accepted are `https`, `http` only for loopback, and private-use schemes with a dot
  (RFC 8252).
- **kernoid's own apps** sign in with a **built-in public client per instance**: of no tenant, usable by every account
  of the instance, made with the instance, changed by nobody, and therefore no aggregate. The discovery document names
  it (`kernoid_apps_client_id`); its redirect URIs are `dev.kernoid.kernoid:/oauth` and `http://127.0.0.1/oauth`,
  `http://[::1]/oauth` on any port. `offline_access` needs no consent screen for it.
- The scope **`urn:kernoid:data`** lets the access token reach the account's data – JMAP, CalDAV, CardDAV, WebDAV – in
  place of a session or an app password, with the same rights in each of these protocols. It also changes the account's everyday settings – name,
  picture, language, mail settings (`PATCH /v1/account`, `/v1/account/avatar`, `/v1/account/language`,
  `/v1/account/mail-settings`) – but never the password, second factors, passkeys, app passwords, linked services,
  applications or sessions, which need a session logged in with the password. App passwords reach none of the
  settings. The scope `mail` is the one for IMAP and SMTP.
- **PKCE with S256 is required for every client**; there is no implicit flow and no `plain`.
- **Authorize:** `/oauth/v2/authorize` checks client and redirect URI first – errors about them are shown, never
  redirected to – then parks an auth request (10 minutes) and sends the browser to the login UI
  (`<issuer>/login?authRequest=…`). The UI finishes it with its session (`POST /v1/auth-requests/{id}`, GraphQL
  `finishAuthRequest`) and gets the callback URL with a **one-time code** (60 seconds) and `iss` (RFC 9207).
- **Token:** `/oauth/v2/token` (client authentication by Basic header or form) checks code, client, redirect URI and
  PKCE verifier, and issues an **ID token** (RS256 JWT: `iss`, `sub` = account id, `aud`, `azp`, `exp`, `iat`,
  `auth_time`, `nonce`, `sid`, `amr`) and an **access token** (1 hour, stored as SHA-256). A code presented a second
  time revokes the tokens issued for it. Ending the session ends its access tokens.
- **Userinfo** (`/oidc/v1/userinfo`): claims follow the scopes (`profile`: `name`, `preferred_username`; `email`:
  `email`, `email_verified`).
- **Device authorization grant** (RFC 8628): `/oauth/v2/device_authorization` parks an auth request of its own kind
  (the hash of the device code, a user code of eight consonants, 15 minutes). The person logs in on the login UI of
  another device and enters the user code (`POST /v1/device-requests`, GraphQL `enterUserCode`: only with a session;
  wrong codes throttled per account), then answers the auth request as any other – log in, second factor – always with
  consent. Finishing records the session instead of a code. The device polls the token endpoint with its device code
  (`authorization_pending`, `slow_down` adding five seconds, `access_denied` once declined, `expired_token`) and gets
  tokens as from a code, once; a device code that comes back revokes them.
- An application serves accounts of its own tenant and of tenants its project is granted to (7.5);
  `urn:kernoid:tenant:id:<id>` restricts a login further.
- The **issuer** is `<public_scheme>://<primary domain>` of the instance, never taken from a request.
- **Endpoints:** `/.well-known/openid-configuration`, `/oauth/v2/authorize`, `/oauth/v2/token`, `/oauth/v2/keys`,
  `/oauth/v2/revoke`, `/oauth/v2/introspect`, `/oauth/v2/device_authorization`, `/oidc/v1/userinfo`,
  `/oidc/v1/end_session`.
- **Signing keys** are one aggregate per instance; the first login creates and activates one.
- **Refresh tokens** (`krt1.…`) come with every code exchange and live as long as the session they came from. Each
  refresh hands out the next one and uses up the old (rotation); a used refresh token that comes back was copied, and
  every token of that login is revoked (RFC 9700, 4.14.2). A refresh may ask for fewer scopes, not more. Clients revoke
  tokens at `/oauth/v2/revoke` (RFC 7009): a refresh token with its whole login, an access token alone.
- **`prompt` and `max_age`** reach the login UI with the auth request (`GET /v1/auth-requests/{id}`). The server
  enforces: `prompt=login` needs a session newer than the request, `max_age` one at most that old – otherwise finishing
  is refused with the problem type `urn:kernoid:problem:login-required`. The UI ends a request it cannot serve with
  `POST /v1/auth-requests/{id}/decline` and an OpenID Connect error code, which goes back to the application.
- **RP-initiated logout** at `/oidc/v1/end_session` (RP-Initiated Logout 1.0): the session named in `id_token_hint` –
  an ID token of this instance, its signature checked, expired accepted – ends, with its access and refresh tokens.
  The browser goes back only to a `post_logout_redirect_uri` registered for the client. Offline grants survive it.
- **Application options** (`application.options_set`): access tokens as JWTs (RFC 9068: `typ` `at+jwt`, audience the
  application, `scope`, `client_id`, `jti`, project roles) instead of opaque – stored by hash either way, so that
  revocation, introspection and userinfo treat both alike; whether the application may ask for `offline_access`;
  whether it requires consent; its front- and back-channel logout URIs. A back-channel URI must pass the outbound check
  (HTTPS, public address) when it is set and when it is called.
- **Consent** (`account.consent_granted`, `account.consent_revoked`, read model `consents`): needed when the
  application requires it, when it asks for `offline_access`, or with `prompt=consent`. Finishing answers with the
  problem type `urn:kernoid:problem:consent-required` until the login UI finishes with the person's consent. A consent
  covers the scopes agreed to; a request for more asks again. Withdrawing it – by the account, or an administrator who
  holds every permission the account holds – deletes the application's tokens for the account.
- **Offline access:** `offline_access` is dropped from requests of applications that may not ask for it (OpenID
  Connect Core, 11). Refresh tokens of an offline grant carry `offline`, `auth_time` and the checks themselves, outlive
  the session and last 30 days from their last use; their access tokens are not bound to the session. Refreshing still
  checks the account, the tenant, a second factor required since, the project roles, the consent and the
  application's option.
- **Introspection** (RFC 7662, `/oauth/v2/introspect`): a confidential client asks about access and refresh tokens of
  its own project; any other token is reported inactive. A confidential application may have no redirect URIs at all.
- **Logout notifications:** finishing records which applications a session logged in to (`session_applications`).
  Front-channel logout (Front-Channel Logout 1.0): end-session answers with a page of hidden frames for their
  `frontchannel_logout_uri` (with `iss` and `sid`; `frame-src` limited to their origins), then redirects. Back-channel
  logout (Back-Channel Logout 1.0): the worker turns ended sessions into `logout_notifications` and posts a logout
  token (`typ` `logout+jwt`; `iss`, `aud`, `iat`, `exp`, `jti`, `sub`, `sid`, `events`) through the outbound client. A
  notification is leased for a minute while being sent, retried after 30 seconds, doubling up to six hours, eight
  attempts in all, and removed after seven days.
- **Rotation of signing keys** by the worker, hourly: a key active for `oidc.key_rotation_days` gets a successor,
  published (initial) for `oidc.key_publish_hours` before it is activated; an inactive key is removed after
  `oidc.retired_key_days`, never before the ID tokens it signed have expired. Events name `system:key-rotation`.
- **A login UI of the instance's own** (`instance.login_ui_set`, `instances.login_ui_url`): an HTTPS URL without query
  or fragment. Authorize sends the browser there, external providers hand logins back to its `/idp`, and its origin –
  only that – gets CORS answers from the `/v1` API (without credentials: the UI sends the session token as a bearer
  token).
- **Cross-origin calls:** discovery, keys, token, revocation and userinfo answer requests from any origin (CORS,
  without cookies).

### 7.3 Second factors

- **Further checks of a session:** TOTP (`POST /v1/sessions/current/totp`) and a passkey
  (`/v1/sessions/current/passkey/start|finish`) add `totp` or `passkey` to the session's checks (`session.checked`).
  The ID token's `amr` follows RFC 8176: `pwd`, `otp`, `pop`, and `mfa` with more than one factor – a passkey with
  user verification counts as two.
- **Logging in with a passkey alone** (`/v1/sessions/passkey/start|finish`): a discoverable passkey, no name, no
  password; the answer tells nothing about which accounts exist. Failed attempts count against the client address.
- **Setting up and removing** TOTP and passkeys (`/v1/account/totp`, `/v1/account/passkeys`) needs a session from the
  last 15 minutes – otherwise `401` with `urn:kernoid:problem:login-required`. Operators reset all second factors of an
  account (`kernoid account reset-second-factors`).
- **TOTP** (RFC 6238): HMAC-SHA1, six digits, 30-second steps, one step of tolerance; every code works once (the last
  accepted step is kept); failed codes are limited like passwords. The secret (160 bits) is sealed with the main key;
  `account.totp_enabled` carries none of it. Setup answers with a QR code (byte mode, error correction M) as an SVG
  `data:` URL.
- **Passkeys** (W3C WebAuthn Level 3): kernoid verifies client data, authenticator data and COSE keys (ES256, EdDSA
  with Ed25519, RS256 – RFC 9052/9053), CBOR with definite lengths only (RFC 8949). User verification is required.
  Registration asks for no attestation (`none`): any authenticator with user verification is accepted, no attestation
  statement is verified. Challenges are kept on the server for five minutes and used once; signature counters are kept,
  so a cloned key is refused.
- **Relying party:** the instance. Its **RP ID** is `passkey_rp_id` (`instance.passkey_rp_id_set`), which starts as
  the instance's first domain and does not follow the primary domain; it may be set to a domain of the instance or a
  parent domain of one, and a domain the RP ID needs cannot be removed. Its origins are every domain of the instance
  and its own login UI; kernoid answers `/.well-known/webauthn` with them (related origins).
- **Requiring a second factor** per tenant (`tenant.mfa_requirement_set`) or per application
  (`application.mfa_requirement_set`). A session passes with two different checks, or a passkey. Finishing an auth
  request is refused with `urn:kernoid:problem:mfa-required` – the login UI asks for a factor or has one set up – and
  so is refreshing, so a requirement switched on later reaches existing logins. Managing one's own account stays
  possible with a password session.
- **Sessions and data:** a session reaches the account's data – JMAP, CalDAV, CardDAV, WebDAV, the routes of modules,
  one's own mail settings, pictures and shares – only with the second factor its tenant requires (after the grace
  period); otherwise `401` with `urn:kernoid:problem:mfa-required`. So does adding an app password. Logins with a
  password over HTTP Basic and the mail protocols need an app password when the account needs a second factor
  (KPR 0002).
- **Recovery codes:** ten at a time (`xxxx-xxxx-xxxx-xxxx` from 31 unambiguous characters, about 79 bits), shown once,
  stored only as SHA-256 bound to the account; each works once as a further check (`recovery`, `amr` `otp`). New ones
  replace all earlier ones and need a recent session; guesses are limited. `GET /v1/account/factors` tells the login UI
  which factors an account has and how many codes are left.
- **Grace period** (`tenant.mfa_grace_set`, 0 to 365 days): an account without a second factor may log in without one
  until that many days after the requirement or the account began (`tenants.mfa_required_since`,
  `accounts.created_at`). `GET /v1/account/factors` says until when (`setup_due`). An account that has a factor uses
  it; an application's own requirement and a tenant administered by someone of another tenant know no grace period.

### 7.4 Groups, roles and administration

- **Groups** (`group`, owned by the tenant): a name, members (accounts of the same tenant) and addresses. They hold
  roles, are distribution lists and receive grants on mail, calendars, address books and files. A group that holds
  roles cannot be removed until they are revoked.
- **Tenant permissions:** `directory.read`, `tenant.manage` (name, modules), `domains.manage`, `policies.manage`,
  `accounts.manage`, `groups.manage`, `roles.manage`, `projects.manage`, `applications.manage`,
  `authorizations.manage` (project roles), `identity_providers.manage` (7.7), `provisioning.manage` (SCIM tokens, 7.8).
  **Instance permissions:** `instance.read`, `instance.manage` (name, domains, signing keys), `tenants.manage`,
  `instance_roles.manage`.
- **Built-in tenant roles:** `tenant_admin` (all tenant permissions), `user_manager` (directory, accounts, groups,
  authorizations), `application_manager` (directory, projects, applications), `auditor` (directory).
- **Roles of a tenant's own** (`tenant.role_defined`, `tenant.role_deleted`): a name and at least one tenant
  permission; names of built-in roles are taken. A role can be deleted once nobody holds it; changing its permissions
  changes its holders' at once.
- **Built-in instance roles** (`instance.role_granted`, `instance.role_revoked`): `instance_admin` (all instance
  permissions, and all tenant permissions in every tenant of the instance) and `instance_auditor` (`instance.read`, and
  `directory.read` in every tenant). They go to accounts or groups of any tenant of the instance.
- **Instance roles of an instance's own** (`instance.role_defined`, `instance.role_deleted`, with
  `instance_roles.manage`): a name and at least one permission; instance permissions apply at the instance, tenant
  permissions in every tenant of it. Deleted once nobody holds it.
- Roles are assigned to an account or a group as events of the tenant (`tenant.role_granted`, `tenant.role_revoked`)
  or of the instance; an account holds the permissions of its own roles and of its groups' roles.
- **Administration through the API** acts on the tenant of the session's account. Instance administrators name another
  tenant of the instance with the header `kernoid-tenant`; for anyone else another tenant does not exist (`404`). Every
  operation checks its permission in one place, which REST and GraphQL both use. If the account's tenant or the tenant
  administered requires a second factor, so does administration. Events name the administrator as creator
  (`account:<id>`).
- **No escalation:** granting roles needs `roles.manage` (instance roles `instance_roles.manage`, project roles
  `authorizations.manage`); changing the members of a group needs, besides `groups.manage`, the permission to grant
  what the group holds. Setting another account's password, resetting its second factors, deactivating it or ending
  its sessions needs every permission that account holds. An application's requirement of a second factor only adds to
  the tenant's.
- **Someone must stay in charge:** the last `tenant_admin` assignment of a tenant and the last `instance_admin`
  assignment of an instance cannot be revoked, nor can anything be done that would leave no **active** account
  administering – only active accounts of active tenants count, directly or through a group. Revoking an assignment,
  deactivating an account, removing a group member or deactivating a tenant is refused if it removes the last one. An
  instance administrator cannot deactivate their own tenant. Operators assign administrators from the command line
  (`kernoid tenant grant`, `kernoid instance grant`).
- **Own account:** everyone lists and ends their own sessions, changes their display name and – with the current
  password and a recent session – their password, which ends their other sessions.
- **Pictures of accounts:** an account sets, replaces and removes its own picture (`PUT`/`DELETE
  /v1/account/avatar`): PNG, JPEG or WebP, recognised by its first bytes, never SVG, up to 1 MiB. A picture is content:
  sealed with the tenant's key in object storage under a new version each time, named in `account_avatars`. Everyone
  logged in to the tenant lists them (`GET /v1/avatars`) and loads them (`GET /v1/avatars/{account}`, with `nosniff`
  and a sandboxing Content-Security-Policy).

### 7.5 Projects

- **Projects** (`project`, owned by the tenant): a name, roles (key, display name, optional group) and two settings:
  `role_assertion` puts the account's project roles into ID tokens and userinfo; `role_check` lets only accounts with a
  role in the project log in to its applications – checked when a login is finished and when tokens are refreshed.
- **Authorizations** (`authorization`, one per project and account or group): which project roles an account or group
  of the tenant holds. An account holds the roles given to it and to its groups.
- **Applications** belong to a project (`application.added` carries it; `application.project_set` moves one).
  Applications without a project have no project settings.
- **The claim** `urn:kernoid:project:roles`: keyed by role key, then tenant id, with the tenant name as value. It is
  issued when the project asserts roles, or when the client asks for the scope `urn:kernoid:project:roles`.
- A project role can be removed once nobody holds it, a project once it has no applications and no role is given.
- **Project grants** (`project.granted`, `project.grant_revoked`): a project's tenant grants it to another tenant of the
  instance – named by id or by a verified mail domain – with some of its roles. That tenant's administrators give
  those roles to their own accounts and groups (`authorizations.manage`); its accounts may then log in to the project's
  applications, and the roles claim names their tenant. The project's tenant sees every tenant's authorizations, a
  granted tenant only its own. A grant, or a role in it, can be taken back once that tenant no longer holds it; a
  project with grants cannot be removed.
- Roles reach resource servers in JWT access tokens and introspection answers (7.2).

### 7.6 Login UI, account area and SDK

- **The login UI** is built into kernoid and served at `/login`. It answers auth requests (`/login?authRequest=…`):
  log in with a login name and password or a passkey, ask for a second factor or have one set up when it is required,
  honour `prompt` and `max_age`, offer another account, decline. `/login/account` is the account page: name, password,
  TOTP, passkeys, recovery codes, sessions; it asks for a second factor, or has one set up, when the tenant requires
  one.
- **The web app's account area** (`/app`, `#/account`), with the session cookie: name and picture, the language of
  kernoid's emails (KPR 0003), password, TOTP, passkeys, recovery codes, linked providers (KPR 0003), app passwords,
  consents, sessions, and the account's mail settings (KPR 0002). It changes nothing beyond the account itself.
- **Session cookie:** a login with `"cookie": true` sets `__Host-kernoid-session` (`kernoid-session` without HTTPS) –
  `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, as long as the session – and leaves the token out of the answer;
  logout removes it. Without it, a login answers with the token, for clients that send it as a bearer token. A request
  uses the bearer token if it has one, else the cookie.
- **Cross-site request forgery:** a request that authenticates with the cookie and changes something (any method but
  `GET`, `HEAD`, `OPTIONS`; GraphQL counts as a change) MUST carry the header `kernoid-csrf` and an `Origin` of the
  instance – one of its domains (over HTTPS if the installation uses it) or its own login UI; otherwise `403` with
  `urn:kernoid:problem:csrf`. kernoid answers CORS preflights only for the instance's own login UI.
- **The TypeScript SDK** (`@kernoid/sdk`) has no runtime dependencies. `OidcClient` logs a web app in as a public
  client: authorization code with PKCE, the ID token verified against the instance's JWKS (signature, issuer,
  audience, expiry, nonce), refresh, userinfo, revocation, logout. `LoginClient` wraps the session API for login UIs
  and account pages, with the WebAuthn translation for passkeys. The login UI, the web app and the SDK talk to the
  server only through the protocol; any OpenID Connect library can log in with kernoid.
- **Consent screen:** on `consent-required` the UI shows what the application asks for and finishes with the consent;
  the account page lists the applications allowed and withdraws consents.
- **Languages:** English and German; the browser's first language of the two, overridden by `?lang=`.
- **Passkeys in autofill** (WebAuthn conditional mediation): the login field has `autocomplete="username webauthn"`;
  where supported, the page asks for a passkey with `mediation: "conditional"` and aborts that request before any
  other.

### 7.7 External identity providers

- **Providers** (`identity_provider`, owned by a tenant or the instance): a tenant connects another OpenID provider –
  issuer, client id, scopes, an optional client secret (sealed with the main key, never in an event) – and routes some
  of its verified mail domains there. `auto_create` creates an account at the first login, `auto_link` links an
  existing one; both only for an email address the provider marks verified (`email_verified`) on a verified domain of
  the tenant. Administered with `identity_providers.manage`. A provider with `register` is offered to everyone on the
  login page and creates external accounts where registration is open; an account with the provider's verified address
  is proposed for linking, never linked unasked (KPR 0003).
- **Links** (`account.link_added`, `account.link_removed`): the provider's `sub` logs in as the linked account. One
  external identity is linked to one account; a provider with linked accounts cannot be removed.
- **Flow:** the login UI asks where a name logs in (`GET /v1/login-options` – by domain, saying nothing about whether
  the account exists), starts the login (`POST /v1/idp-logins`: PKCE, `state`, `nonce`, `login_hint`), the provider
  sends the browser to `https://<instance>/idp/callback`, kernoid exchanges the code, verifies the ID token against the
  provider's keys (RS256/384/512, PS256, ES256/384; issuer, audience, `azp`, expiry, nonce) and sends the browser to
  `/login/idp` with a one-time code in the fragment, which the UI exchanges for a session
  (`POST /v1/idp-logins/session`). No session token ever appears in a URL.
- **Factors:** the session's checks are `idp`, and `idp_mfa` when the provider's `amr` contains `mfa`; a tenant that
  requires a second factor accepts such logins.
- **Outbound requests** to providers go only over HTTPS to public addresses – checked for the URL, every address DNS
  gives and every redirect – unless the installation sets `outbound.allow_private_networks`.
- **Providers for the whole instance** (owner the instance; `instance.manage`): the verified domains of any tenant of
  the instance may be routed to them – one provider per domain – and accounts are found, linked or created in the
  tenant whose domain the address is on. Tenants see them and cannot change them. A linked account must belong to the
  provider's instance (and tenant, for a tenant's provider).
- **Profile sync** (`sync_profile`): at every login of a linked account, its display name becomes the provider's.
  Addresses are not changed by logins.

**SAML 2.0:**

- A provider with SAML settings – SSO URL, signing certificates, optionally the attributes for address and name – gets
  an AuthnRequest (HTTP-Redirect binding, `RelayState` as the state) and posts its Response to
  `https://<instance>/idp/saml/acs` (HTTP-POST binding). kernoid's entity ID is `https://<instance>/idp/saml`, its
  metadata at `/idp/saml/metadata`.
- **Signature profile:** exactly one enveloped `ds:Signature` as a child of the element it signs, with one reference to
  exactly that element's `ID`; the transforms enveloped-signature and Exclusive XML Canonicalization (with a
  PrefixList); digests SHA-256/384/512; signatures RSA-SHA256/384/512 or ECDSA-SHA256/384; no `ds:Object`; only the
  configured certificates, never a key from the message.
- **Parsing:** DTDs, entities other than the predefined ones, processing instructions and duplicate IDs are refused;
  size and depth are bounded; comments are dropped. The message is parsed once, and values are read from the very
  element that was verified.
- **Checks:** the one Assertion is taken only if a valid signature covers it or the Response around it (every
  signature present must verify); issuer, `InResponseTo`, destination, recipient, time windows and audience are
  checked. The NameID is the subject; an `AuthnContextClassRef` for more than one factor counts as `idp_mfa`. An
  address the tenant's own SAML provider asserts on a verified domain of the tenant counts as verified.
- **kernoid's SAML key** (`saml_sp_keys`): RSA 2048, made at first use, sealed with the main key, with a self-signed
  certificate (ten years) that the metadata publishes for signing and encryption. With `sign_requests`, AuthnRequests
  are signed (redirect binding: RSA-SHA256 over the URL-encoded query, SAML Bindings 3.4.4.1).
- **Changing the key** (`instance.manage`): an instance may have several keys – `next` (in the metadata, decrypting,
  not signing), `active` (signing; one) and `retired` (not in the metadata, still decrypting). A new key waits until an
  administrator activates it; activating retires the previous key in the same transaction. Decrypting tries each key.
- **Encrypted assertions:** an `EncryptedAssertion` is decrypted with kernoid's key – key transport RSA-OAEP
  (`rsa-oaep-mgf1p`, or `xmlenc11#rsa-oaep` with SHA-1 or the same SHA-2 for digest and mask), data AES-128/256-GCM, or
  AES-128/256-CBC only when a verified signature over the Response covers the ciphertext; then the same checks apply. A
  signature over the Response counts when it verifies on the Response as received; otherwise the decrypted Assertion
  must carry a valid signature of its own, and every failure from unwrapping the key to that signature gives the same
  error. Exactly one assertion – plain or encrypted – is accepted. RSA PKCS #1 v1.5 key transport is not supported.
- **Single logout** (`/idp/saml/slo`, in the metadata): a session from a SAML login keeps its NameID and SessionIndex
  (`idp_sessions`). Logging out at kernoid (`POST /v1/sessions/current/logout`, GraphQL `logout`) ends the session and,
  if the provider has an `slo_url`, answers with the provider's address and kernoid's signed LogoutRequest; the
  provider's LogoutResponse sends the browser back to the login UI (matched by `InResponseTo`, kept ten minutes in
  `saml_logouts`). A provider's own LogoutRequest must carry a signature by one of its certificates (RSA or ECDSA with
  SHA-256 or more), is checked for destination and expiry, ends the sessions of that NameID (and SessionIndex), and is
  answered with kernoid's signed LogoutResponse. `/idp/saml/slo` takes requests and responses in the HTTP-Redirect
  binding and, posted, in the HTTP-POST binding (then with an XML signature over the root element); kernoid answers in
  the HTTP-Redirect binding.
- **Single logout at end-session:** when an application logs out a session that came from a SAML provider with single
  logout, the browser goes to the provider with kernoid's LogoutRequest first; the provider's answer sends it on to the
  application's `post_logout_redirect_uri` (kept with the request in `saml_logouts`).

### 7.8 Provisioning with SCIM 2.0

- A tenant's directory creates, changes and deactivates its accounts and groups at `https://<instance>/scim/v2`
  (RFC 7643, RFC 7644): `Users`, `Groups`, `ServiceProviderConfig`, `ResourceTypes`, `Schemas`.
- **Tokens** (`tenant.scim_token_added`, `tenant.scim_token_removed`): the directory authenticates with a token of the
  tenant (`kscim1.…`, stored as SHA-256, shown once), created with `provisioning.manage`. Events it causes name it
  (`scim:<token id>`).
- **Users are accounts:** `userName` is the login name – an address on a verified domain of the tenant (accounts
  provisioned by a directory are native), or a username if the tenant allows them (KPR 0003); further `emails` on such
  domains become aliases; `displayName` or `name` the display name; `externalId` is kept (`account.external_id_set`).
  `DELETE` deactivates the account and ends its sessions; it does not delete it.
- **Groups** are groups (`group.external_id_set` for `externalId`).
- **Filters** on `userName`, `externalId`, `displayName` with `eq`; paging with `startIndex` and `count`; sorting with
  `sortBy` (`userName`, `displayName`, `externalId`, `meta.created`) and `sortOrder`. PATCH also accepts capitalised
  operations, booleans as strings and operations without path.
- **Versions:** `meta.version` is the sequence of the resource's last event, as a weak ETag; `meta.created` and
  `lastModified` come from its events. PUT, PATCH and DELETE with `If-Match` are refused with `412` if the resource
  changed since.
- **Passwords** (`password`, write-only) set the account's password – only for accounts the token may manage – and end
  its sessions.
- **Bulk** (`/Bulk`, RFC 7644, 3.7): up to 100 operations and 1 MiB, run in order as the single requests they stand
  for; `bulkId:<id>` refers to a resource made by an earlier operation (one made later is a `409`); `failOnErrors`
  stops after that many errors.
- **Safeguards:** a SCIM token holds `directory.read`, `accounts.manage` and `groups.manage`. It cannot deactivate an
  account holding more, nor change the members of a group that holds roles.

## 8. Actions and hooks

Outside services integrate from outside the process; no foreign code is loaded into it. Not implemented yet.

- **Targets** (where to call: URL, timeout, how to treat errors) and **executions** (when: on a public event, before or
  after an API operation, or at a decision point such as "before a login completes" or "before a message is
  accepted").
- Event deliveries are queued in the transaction that wrote the event and delivered by the worker, in order, with
  retries.
- Hooks are synchronous, with a timeout per target and a cap for all targets of one request; on failure the hook's
  policy decides (allow or deny). A hook can refuse with a status and a message for the user.
- Requests are signed (`t=<unix time>,v1=<HMAC-SHA256>`, with a tolerance against replays). Targets are registered per
  tenant through a manifest and act with a service account limited to what the manifest declares.

## 9. Transport and APIs

- **TLS:** kernoid serves HTTPS itself (`[http.tls]`, or certificates from an ACME CA) or runs behind a reverse proxy,
  whose forwarded headers it believes only from `trusted_proxies`. Mail protocols always use kernoid's own TLS.
- **ACME** (RFC 8555, account keys ES256): the worker orders certificates for every instance domain with the HTTP-01
  challenge. The account key, certificates and their keys (sealed with the main key), challenge answers and failed
  attempts live in PostgreSQL (`acme_accounts`, `tls_certificates`, `acme_challenges`, `acme_orders`), so every `api`
  process serves every certificate by SNI and answers every challenge; an advisory lock lets one worker order at a
  time. At most ten orders an hour; failures wait an hour, doubling up to a day; names for local use are not ordered.
  The operator agrees to the CA's terms explicitly (`terms_agreed`).
- **Several workers:** every worker job is safe in more than one process – projection cursors with
  `FOR UPDATE SKIP LOCKED`, logout notifications leased, clean-up idempotent, key rotation and ACME behind
  session-level advisory locks.
- **APIs:** REST described by OpenAPI (`/openapi.json`) and GraphQL (`/graphql`), with the same operations and the same
  permission checks. Errors are problem details (RFC 9457). GraphQL queries are limited in depth and complexity.
- **One version of each API at a time.** Experimental API parts are marked as such and removed or stabilised within
  one minor version.

## 10. Recovery and other logins

- **Resetting a forgotten password** by oneself, through a verified contact address. **OPEN:** not built yet; until then
  an administrator sets a new password.
- **Recovery** of an instance whose administrators have all lost access is the operator's CLI: it talks to the
  database directly, its changes are events naming `operator`, and kernoid refuses changes that would leave nobody
  active in charge. Whoever can run it holds the installation anyway (database and main key).
- SAML responses and OpenID Connect logins of other providers end in a session of the session API (7.7). LDAP binds do
  not: they log in as mail programs do (KPR 0003).

## Security considerations

- Forwarded host and client headers are believed only from trusted proxies; issuer and links never come from the
  request.
- Credentials – password hashes, session and refresh tokens, client secrets, codes, private keys, TOTP secrets,
  passkey keys and counters – are never in events; they live in their own tables, as hashes or sealed.
- Login failures are indistinguishable and equally slow; throttling counts per name, per client address and per
  device; anonymous requests write no events.
- PKCE is required; refresh tokens rotate, and a reused one revokes the whole login.
- Session cookies are `__Host-`, `HttpOnly`, `SameSite=Lax`, and changes through them need a custom header and the
  instance's `Origin`.
- Outbound requests go only over HTTPS to public addresses, checked for DNS and redirects, against server-side request
  forgery.
- The SAML profile is strict: one enveloped signature per signed element, keys only from configuration, values read
  from the element verified, no DTDs or entities, CBC only under a verifying signature, uniform errors on decryption
  failures. kernoid's SAML and WebAuthn code and its JOSE and COSE are part of an external audit before 1.0.
- Escalation is refused: changing what someone holds needs every permission they hold; the last active administrator
  cannot be removed. The check and the change MUST be one transaction (**OPEN:** the check runs before it; two
  simultaneous changes could slip past, and the operator's CLI is the way back).
- SCIM `If-Match` is checked before the change, not in the same transaction.
- Pictures are served with `nosniff` and a sandboxing Content-Security-Policy; SVG pictures are refused.

## Open questions

- The `resource` aggregate (rooms, devices).
- A session lifetime set by the tenant's policy within the instance's limits.
- An allow-list of authenticator models (AAGUIDs, with attestation).
- Single logout for sessions an administrator ends (needs the SOAP binding); sending kernoid's own SAML messages in
  the HTTP-POST binding.
- SCIM filters beyond `eq` on three attributes; `If-None-Match` for reads.
- Wildcard certificates (need DNS-01); ACME Renewal Information (RFC 9773).
- Actions and hooks (section 8).

## References

- RFC 6238 – TOTP
- RFC 7009 – OAuth 2.0 Token Revocation
- RFC 7643, RFC 7644 – SCIM 2.0
- RFC 7662 – OAuth 2.0 Token Introspection
- RFC 8176 – Authentication Method Reference Values
- RFC 8252 – OAuth 2.0 for Native Apps
- RFC 8555 – ACME
- RFC 8628 – OAuth 2.0 Device Authorization Grant
- RFC 8949 – CBOR; RFC 9052, RFC 9053 – COSE
- RFC 9068 – JWT Profile for OAuth 2.0 Access Tokens
- RFC 9207 – OAuth 2.0 Authorization Server Issuer Identification
- RFC 9457 – Problem Details for HTTP APIs
- RFC 9700 – OAuth 2.0 Security Best Current Practice
- RFC 9773 – ACME Renewal Information (informative)
- OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0, Front-Channel Logout 1.0, Back-Channel Logout 1.0
- OASIS SAML 2.0 Core, Bindings, Metadata
- W3C XML Signature Syntax and Processing 1.1; Exclusive XML Canonicalization 1.0; XML Encryption 1.1
- W3C Web Authentication Level 3
- KPR 0002, KPR 0003, KPR 0004, KPR 0005, KPR 0020
