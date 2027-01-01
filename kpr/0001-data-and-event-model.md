<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0001 – Tenancy, events and rights

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines the objects kernoid is built from – installations, instances, tenants and their aggregates –,
how a request finds its instance and tenant, how identity and administration are stored as events, the rules that
follow for consistency and keys, and who may administer what: groups, roles, projects and their grants. Content (mail,
calendars, files) is data, not events; its documents build on this one. Logins are KPR 0003, OpenID Connect and other
ways of federation KPR 0023, the administration API KPR 0024.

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
  an unknown host gets `404`; there is no fallback instance. The host is `Host`, or `:authority` in HTTP/2; a request that
  names two different ones has none. The host is taken from the connection, or from a
  forwarded header **only if the connection comes from a configured trusted proxy** (`http.trusted_proxies`) – and then
  only from the headers the configuration says that proxy sets, `X-Forwarded-*` or `Forwarded` (RFC 7239;
  `http.forwarded_headers`): what else a request carries is the client's. Links kernoid sends (invitations, notices) are built from the instance's configured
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
  `urn:kernoid:tenant:domain:{domain}` (a domain the tenant has proven); a login outside that tenant is refused.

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
| `identity_provider` | tenant or instance | an external OpenID or SAML provider (KPR 0023, 2) |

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
  the event `account.password_changed`, which carries no hash – but says what whoever changed their own password left logged in.
- Argon2id with at least 19 MiB, 2 passes and 1 lane, stored as PHC strings; a hash made with other parameters is
  replaced at the next successful login. Passwords have at least 12 characters and at most 1024 bytes.
- A failed login says only that **login name or password are wrong**: an unknown name, a wrong password, an account
  without password and an account of another instance give the same answer in the same time (an unknown name is
  checked against a dummy hash). That an account or its tenant is deactivated is said only after the right password.
- Failed attempts are limited (KPR 0003, 11).
- **Password links.** The operator can make a link with which a person sets the password of an account – how a first
  administrator gets in (KPR 0024, 7). It works once, for 24 hours, for an active account that logs in with a password;
  a newer link or a new password ends it. Its token (`kpl1.`) stands in the fragment of the page
  `/login/password`, so that no server log has it, and only its hash is kept (`password_links`); the event
  `account.password_link_made` carries the expiry. Setting the password ends the account's sessions and leaves its
  second factors. Wrong tokens are limited per client address.

*3.2 (modules) is now KPR 0024, 2.*

## 4. Events

- **Names** are `<aggregate>.<past tense>`: `account.added`, `group.member_added`. An event says what happened, not
  what was requested.
- **Payloads are versioned** per event type (`revision`). A changed payload gets a new revision; older revisions are
  read by upcasting. Stored events are never rewritten.
- **Creator** is the account, service account, token or `system` that caused the event; with the event's time it is
  the audit log.
- **Internal and public events are separate.** Integrations (KPR 0024, 3) receive a curated, versioned set of public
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

Transaction ids belong to a PostgreSQL cluster. After a logical restore into another one the events are from transactions
it has not come to: `kernoid migrate` numbers them anew, in their order and each still on its side of every cursor, and a
projection whose cursor is ahead of the cluster refuses to run before.

## 6. Keys

- **Content keys** per tenant, 256 bits, wrapped by the 256-bit main key; both seal with XChaCha20-Poly1305
  (`kernoid_crypt::seal`, one implementation for all of it). A sealed value is bound to its place and names its key,
  so that rotation leaves it readable. Both rotate (`kernoid keys rotate`, `kernoid keys rewrap`).
- **Everything under the main key** has a purpose, and its context begins with the purpose's own prefix. Nothing is sealed
  without naming one, and whoever adds a purpose says where it lies: `kernoid keys rewrap` seals all of it again with a
  new main key, `kernoid keys status` counts it by key. What no configured key opens is reported and left as it is.
- **OIDC signing keys** per instance with the states *initial → active → inactive → removed*: a new key is published
  before it signs; an old one stays published until the tokens it signed have expired (KPR 0023, 1).
- **Secrets** kernoid must read again (SMTP relay passwords, IdP client secrets, webhook secrets) are encrypted with
  keys per purpose under the main key, each purpose with one key for new data and older ones for reading; rotation
  adds a key.
- **Passwords** are stored only as Argon2id hashes, apart from the events (3.1).

## 7. Groups, roles and projects

*7.1 (sessions), 7.3 (second factors) and 7.6 (login UI, account area, SDK) are now KPR 0003, 11 to 13; 7.2 (OpenID
Connect), 7.7 (external identity providers) and 7.8 (SCIM) are KPR 0023, 1 to 3.*

### 7.4 Groups, roles and administration

- **Groups** (`group`, owned by the tenant): a name, members (accounts of the same tenant) and addresses. They hold
  roles, are distribution lists and receive grants on mail, calendars, address books and files. A group that holds
  roles cannot be removed until they are revoked.
- **Permissions** of tenants and of the instance are the catalogue of KPR 0024, 5.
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
- **No escalation:** nobody gives, takes away or defines what they do not hold themselves, at the same level – a role
  with all its permissions, the members of a group with what the group's roles give. Granting roles needs `roles.manage`
  (instance roles `instance_roles.manage`, project roles `authorizations.manage`); changing the members of a group
  needs, besides `groups.manage`, the permission to grant what the group holds. Changing how another account logs in –
  its password or a link to set one, second factors, sessions, addresses (aliases too), username, contact address,
  linked providers, whether it is active, a service account's secrets – needs every permission that account holds. So
  does getting at what it keeps, or letting others: its mail, calendars, address books, files and the copy of its
  encryption key (KPR 0002, 12.3). Letting someone join a group needs every permission of the people who share any of
  that with the group. Deactivating a tenant, or changing whether it requires a second factor, needs the instance's
  permissions its accounts hold. The same holds for SCIM tokens and identity providers (KPR 0023) and for software
  (KPR 0024, 6). An application's requirement of a second factor only adds to the tenant's.
- **Someone must stay in charge:** the last `tenant_admin` assignment of a tenant and the last `instance_admin`
  assignment of an instance cannot be revoked, nor can anything be done that would leave no **active** account
  administering – only active people of active tenants count, never service accounts, directly or through a group, and no service
  accounts. Revoking an assignment,
  deactivating an account, removing a group member or deactivating a tenant is refused if it removes the last one. An
  instance administrator cannot deactivate their own tenant. Operators assign administrators from the command line
  (`kernoid tenant grant`, `kernoid instance grant`).
- **Own account:** everyone lists and ends their own sessions, changes their display name and – with the current
  password and a recent session (KPR 0003, 12) – their password, which ends their other sessions.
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
- Roles reach resource servers in JWT access tokens and introspection answers (KPR 0023, 1).

### 7.9 Programs that read who has access

A program may show who holds which role in it, without reading the tenant's directory.

- **The right is a project role:** `kernoid.access.read`, given to a service account (KPR 0023, 5) by the same
  authorizations as every project role – visible where those are, recorded as `authorization.granted` and
  `authorization.revoked`. A second role, `kernoid.access.email`, adds people's addresses and allows nothing by itself.
  Both count only if given to the service account itself: a role a group gives would let a program read because somebody
  added it to the group. To a person they give nothing.
- **Who gives it** needs `directory.read` besides `authorizations.manage`: nobody hands on what they may not read.
- **The question** (`GET /v1/program/access`, GraphQL `programAccess`) takes the service account's token for the project.
  The project is the token's; the request cannot name one. Account and roles are looked up at every request, so that a
  role taken back or a deactivated account counts at once.
- **The answer,** in pages (KPR 0024, 4) in the order of the accounts' ids: each person and service account of **the
  service account's tenant** that holds a role in the project, with its id, kind, display name, whether it is active, and
  its roles – for each, whether it was given to the account itself, and the groups that give it. A group appears only
  for a role of this project; that an account is in other groups is not said. A deactivated account is in it as long as
  it holds a role. The service account finds itself there, too.
- **Addresses** are apart because name and role are enough to show who has access, while addresses make a directory of the
  list. It is the address a login gives (KPR 0003, 1).
- **Refusals** say nothing about others: `401` without a valid token of a service account, `403` if the role was not given.
  A token for a project of another tenant is refused like one for a project that does not exist.
- A project granted to other tenants (7.5) does not show their accounts to the program of its own tenant; each of them can
  give the role to a service account of its own, if its grant has it. **OPEN:** whether a grant may let the project's own
  tenant read them.
- Groups have accounts as members, never groups, so one step resolves them.

*8 (actions and hooks) is now KPR 0024, 3; 9 (transport and APIs) KPR 0024, 1; 10 (recovery) KPR 0003, 14.*

## Security considerations

- Forwarded host and client headers are believed only from trusted proxies, and only those the proxy sets: one that sets
  `X-Forwarded-*` passes a `Forwarded` on as the client wrote it. An address that comes before a hop nobody can read
  (`for=unknown`) does not count; the client then has the address of the last known proxy. Issuer and links never come
  from the request.
- Credentials – password hashes, session and refresh tokens, client secrets, codes, private keys, TOTP secrets,
  passkey keys and counters – are never in events; they live in their own tables, as hashes or sealed.
- Escalation is refused: changing what someone holds needs every permission they hold; the last active administrator
  cannot be removed. The check and the change MUST be one transaction, so that of two simultaneous changes neither slips
  past the other.
- Pictures are served with `nosniff` and a sandboxing Content-Security-Policy; SVG pictures are refused.

## References

- OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0, Front-Channel Logout 1.0, Back-Channel Logout 1.0
- OASIS SAML 2.0 Core, Bindings, Metadata
- W3C XML Signature Syntax and Processing 1.1; Exclusive XML Canonicalization 1.0; XML Encryption 1.1
- W3C Web Authentication Level 3
- KPR 0002, KPR 0003, KPR 0004, KPR 0005, KPR 0020, KPR 0023, KPR 0024
