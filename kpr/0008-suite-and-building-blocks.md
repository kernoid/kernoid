<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0008 – Architecture and embedding

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

kernoid is built from building blocks: Rust crates and Flutter packages in one repository. This document defines the
layers they belong to, the crates of each layer, the licence of each part, and the **services** – parts of kernoid an
installation may leave out. Programs build on these blocks; an installation runs only what it wants.

A program's server can take accounts, logins and administration from kernoid instead of building its own, in one of
two ways: **beside** a kernoid, as a relying party of OpenID Connect (`kernoid-auth`), or **built in**, with kernoid's
identity running in the program's process (`kernoid-server` without default features). This document defines both,
the database layout of a built-in identity and how a built-in identity becomes a kernoid of its own.

kernoid offers building blocks that programs need beside identity, mail, files and spaces: evidence and time stamps,
access by relationships, search on the device, jobs, notifications, privacy and retention, and limits. This document
is their frame: the principles they share, how each is cut into a kit part and a server part, and the conventions for
their server crates. Each block has its own KPR (0015–0021).

kernoid's apps, and the apps of other programs, are put together from Flutter packages in `kit/flutter/`. An app
hands the shell a list of **features**; it shows only those its server offers, or those that work on the device
alone. Every app has exactly one native Rust library, built on `kernoid_bridge`, through which a program reaches its
own Rust code.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Kit** – everything an app uses: Rust crates and Flutter packages under MIT.
- **Server crate** – a crate used only by servers, under the AGPL.
- **Program** – any software that builds on kernoid's crates, kernoid's own or another.
- **Service** – a part of kernoid an installation may switch off (section 4).
- **Beside** – the program and a kernoid run as separate servers.
- **Built in** – kernoid's identity runs inside the program's process.
- **Feature** – a part of an app (mail, files, a program's own) that the shell shows in its side bar.
- **Brand** – an app's name, design tokens and word mark.
- **Kit part** – a crate of the kit (MIT).
- **Server part** – a server crate or a feature of one (AGPL).

## 1. Layers

| Layer | What | Licence | Where |
|---|---|---|---|
| **Kit** | what apps use: the Rust SDK, end-to-end encryption, the foundation's device side, mail and calendar formats, building blocks for programs, Flutter packages | MIT | `kit/` |
| **Server crates** | identity, OpenID Connect, mail, calendars and contacts, files, the relay, protocols, modules, platform blocks, the server | AGPL | `crates/` |
| **kernoid's programs** | the binary with its roles, the Kubernetes operator, the terminal app, the web app and login UI | AGPL | `crates/kernoid`, `operator/`, `tui/`, `web/` |
| **Other programs** | software built on kernoid's crates | their own | their own repositories |

Rules:

- A kit crate MUST NOT depend on a server crate. The kit is a Cargo workspace of its own, so that no path to a server
  crate can enter it; its `cargo deny` configuration allows only permissive licences.
- A server crate MAY depend on kit crates.
- The terminal app and the operator are Cargo workspaces of their own.
- A crate is named `kernoid-` and one word. An optional part of one building block is a Cargo **feature** of its crate;
  independent building blocks, and the MIT/AGPL boundary, are separate crates.

## 2. Crates

### 2.1 Kit (MIT, `kit/`)

| Crate | What | Features |
|---|---|---|
| `kernoid-base` | canonical encoding (RFC 8785), hashes `sha256:…`, identities of spaces, base64url | `log` – devices, hybrid logical clocks, events, the log of a space, merging, checkpoints (KPR 0013) |
| `kernoid-codec` | binary encodings, each written once | `base64` – base16, base32, base64 (RFC 4648); `ber`, `der` – X.690; `x509` – certificates and requests, PEM; `deflate` – RFC 1951; `zip` – ZIP archives |
| `kernoid-crypt` | cryptography not exclusively one protocol's, each a feature | `spaces` (default) – keys of persons and devices, hybrid post-quantum keys, streams' keys and tokens, signed events (KPR 0012, KPR 0013), sealed through `seal`; `openpgp` – OpenPGP for mail and vaults (KPR 0006); `pki` – X.509 checked: chains, CRLs, OCSP, CMS; `seal` – XChaCha20-Poly1305 and STREAM; `ece` – Web Push's message encryption (KPR 0019); `password` – password hashing; `otp` – one-time passwords (KPR 0001) |
| `kernoid-blob` | originals by SHA-256; S3-compatible object storage client | |
| `kernoid-mime` | Internet mail messages: reading and writing | |
| `kernoid-markup` | markup languages kernoid reads | `html` – HTML as plain text; `xml` – a strict XML reader |
| `kernoid-pim` | iCalendar, vCard, JSCalendar, JSContact, JMAP patches | |
| `kernoid-spaces` | a device's spaces and their synchronisation through a relay (KPR 0012) | `vault` – vaults on spaces |
| `kernoid-client` | the Rust SDK: JMAP, files, calendars, contacts, the account, OpenID Connect | `sync` – keeping a folder in step with a file store |
| `kernoid-proof` | evidence packages and time stamps (KPR 0015) | |
| `kernoid-access` | access by relationships (KPR 0016) | |
| `kernoid-search` | full-text search on the device (KPR 0017) | |
| `kernoid-jobs` | schedules, backoff, a job queue on devices (KPR 0018) | |
| `kernoid-privacy` | erasable payloads, retention, holds, export archives (KPR 0020) | |

The Flutter packages are in `kit/flutter/` (section 18).

### 2.2 Server crates (AGPL, `crates/`)

| Crate | What | Features |
|---|---|---|
| `kernoid-config` | configuration, roles, services | |
| `kernoid-store` | PostgreSQL, migrations, the event store and projections (`events`, KPR 0001), sealed object storage, tenant keys | |
| `kernoid-auth` | the relying party of OpenID Connect for other servers (section 8) | |
| `kernoid-platform` | building blocks for programs' servers (section 13) | `access` (KPR 0016), `jobs` (KPR 0018; `service-accounts`), `notify` (KPR 0019), `privacy` (KPR 0020), `limits` (KPR 0021) |
| `kernoid-runner` | runs jobs of a queue on another machine (KPR 0018) | |
| `kernoid-accounts` | instances, tenants, accounts, logins, sessions, MFA, groups, roles, projects (KPR 0001, KPR 0003) | |
| `kernoid-passport` | how kernoid and other software trust each other about people: OpenID Connect provider, external identity providers (KPR 0001, KPR 0003) | `saml` – SAML 2.0 providers; `ldap` – the directory over LDAP |
| `kernoid-sieve` | the Sieve interpreter | |
| `kernoid-mail` | the mail store (KPR 0002) | |
| `kernoid-smtp` | SMTP in and out, mail authentication; the SMTP client | `server` |
| `kernoid-imap` | IMAP and POP3 | |
| `kernoid-groupware` | calendars and contacts (KPR 0004) | |
| `kernoid-files` | file stores and drives (KPR 0005) | |
| `kernoid-dav` | CalDAV and CardDAV | |
| `kernoid-jmap` | JMAP | |
| `kernoid-relay` | the relay of spaces (KPR 0012) | `node` – a server as a node of spaces |
| `kernoid-modules` | modules: connections to one particular outside service | `clamav`, `jitsi` |
| `kernoid-web` | the builds of the login UI and the web app | |
| `kernoid-server` | HTTP, REST, GraphQL, the routes of every service | `mail`, `calendars`, `files`, `relay` |
| `kernoid` | the binary: CLI and roles | |

### 2.3 kernoid's programs

`kernoid-tui` (`tui/`), `kernoid-operator` (`operator/`), and the web packages in `web/` (TypeScript SDK, login UI, web
app). kernoid's own apps live in a repository of their own and are made from the kit's Flutter packages (section 18).

## 3. Repository layout

```
crates/            server crates (AGPL), one Cargo workspace
kit/               the kit (MIT), one Cargo workspace with one lock file
  flutter/         Flutter packages (section 18)
tui/               kernoid-tui (AGPL), a workspace of its own
operator/          kernoid-operator (AGPL), a workspace of its own
web/               TypeScript SDK, login UI, web app (AGPL)
kpr/               the KPRs (CC BY 4.0)
```

## 4. Services

A **service** is a part of kernoid an installation may leave out. Identity is always there; the others are named in
the configuration:

```toml
[services]
mail = true            # mail store, SMTP, IMAP/POP3, JMAP Mail, Sieve
calendars = true       # calendars and contacts: JMAP, CalDAV, CardDAV, scheduling
files = true           # file stores, drives, WebDAV, JMAP FileNode, links
relay = true           # hosting end-to-end encrypted spaces (KPR 0012); default: the value of `files`
notifications = true   # one inbox and settings per account (KPR 0019)
```

All are on by default; `relay` follows `files` unless it is set. A service that is off:

- serves **no routes**: its JMAP capabilities are missing from the session, its REST operations answer `404`, its
  GraphQL fields answer `SERVICE_OFF`; WebDAV, CalDAV, CardDAV and the autoconfiguration of mail programs are absent;
- runs **no jobs** and opens **no ports**: its configuration tables (`[smtp]`, `[imap]`) are refused at start with a
  message, and a role only it needs (`smtp`, `imap`, `relay`) does nothing;
- is **not offered**: the web app, the login UI and the administration hide it; `GET /v1/services` (readable by
  anyone) names the services that are on;
- keeps its **tables**: the schema of every service is migrated whatever is on (one history of migrations, section 10).
  Switching a service on later needs no migration.

What KPR 0003 says per account (an account's services, the tenant's rules) still holds; a service that is off for the
installation is off for every tenant.

**Per tenant**, an instance administrator MAY switch off a service the installation runs: event
`tenant.service_switched`, read model `tenants.services_off`; REST `PUT /v1/tenant/services/{service}`, GraphQL
`setTenantService`, CLI `kernoid tenant service`, all requiring `instance.manage`. For the tenant's accounts it is
then as if the installation did not run it: its JMAP capabilities and stores of others shared with them are missing
from the session, CalDAV and CardDAV refuse them (`calendars`), mail programs cannot log in and nothing is delivered
to them (`mail`), the relay founds no space for them (`relay`). Nothing is removed; switching it on again restores
everything. Tenant administrators read the state (`GET /v1/tenant/services`) and do not change it.

**Calendars** need the accounts' mail store (KPR 0004, 2), not the service `mail`: with `mail = false` and
`calendars = true`, accounts have a mail store without mailboxes, SMTP or IMAP.

## 5. Small installations

- **Identity alone:** every service `false`, the roles `api` and `worker`. It needs PostgreSQL only: with
  `[blob] kind = "database"` the few objects identity keeps (account pictures) are stored in PostgreSQL
  (`blob_objects`), sealed like any other object, up to 4 MiB each. `database` is refused while `mail` or `files` is
  on.
- **A relay alone:** `relay = true`, the others `false`, the roles `api`, `worker` and `relay` (or `all`). The relay MAY
  keep large envelopes in PostgreSQL too (`[blob] kind = "database"`). Spaces are founded by accounts of the
  installation, or by anyone on an open relay (KPR 0012).
- **Everything:** all services on.

kernoid requires only PostgreSQL and, where content is kept, S3-compatible object storage.

## 6. Licences

| Part | Licence |
|---|---|
| `crates/**`, `tui/`, `operator/` | AGPL-3.0-or-later |
| `web/sdk`, `web/login`, `web/app` | AGPL-3.0-or-later |
| `kit/**`, including `kit/flutter/**` | MIT |
| API descriptions (`docs/_data/openapi.json`, `docs/api/`) | MIT |
| documentation text and KPRs | CC BY 4.0 |

MIT is used only for what an app under MIT uses, and as little as possible. Code taken over from others keeps its
licence.

**Checks** (CI): the kit's `cargo deny` allows only permissive licences and no crate of `crates/`; every file of
`kit/` carries `MIT`, every other source file a licence of the table (REUSE); every kit crate's `Cargo.toml` says
`license = "MIT"`.

## 7. Building on kernoid's identity

| | **Beside** | **Built in** |
|---|---|---|
| What runs | the program and a kernoid (identity alone suffices, section 5) | the program, with kernoid's identity in its process |
| Login | OpenID Connect against kernoid or any provider | kernoid's login UI and API, mounted in the program's router |
| Accounts | kernoid's; the program maps the subject to its own records | kernoid's, in the program's database, in a schema of their own |
| Crate | `kernoid-auth` | `kernoid-server` without default features |

A program MAY offer both and let its operator choose. Moving from built in to beside keeps the accounts (section 12).

## 8. Identity beside the program: `kernoid-auth`

`kernoid-auth` is the **relying party** of OpenID Connect for a program's server. It is written against the standard
and works with any provider; kernoid's claims are optional extras. It provides:

- discovery, the authorization code flow with PKCE, `state` and `nonce`, the callback, refresh;
- checking ID tokens and JWT access tokens against the provider's keys (JWKS, cached, fetched again for an unknown key
  id);
- `Principal { subject, tenant, roles, name, email, session }` from the claims: the tenant from
  `urn:kernoid:tenant` (present in every ID token, JWT access token and userinfo response kernoid issues), the roles
  from `urn:kernoid:project:roles` (KPR 0001), or from a claim the program names for another provider;
- the program's own **sessions** after login: an HttpOnly cookie for its web app, protected against cross-site requests
  as kernoid's are (header `kernoid-csrf` and the origin), and bearer tokens for its apps; stored behind the trait
  `Sessions` – in the process (`MemorySessions`), in PostgreSQL (`PgSessions`, feature `postgres`: table
  `kernoid_auth_sessions` in the program's database with a migration history of its own; session ids stored only as
  hashes), or in a store of the program's;
- **back-channel logout** (an endpoint ending the sessions of a `sid` or `sub`) and front-channel logout;
- an axum extractor that gives a handler the `Principal` or answers `401`.

Outbound requests MUST go only to HTTPS URLs at public addresses (KPR 0001), except to a provider the operator marks
as local (`allow_private`, for development). kernoid uses the same code for its tenants' external identity providers.

## 9. Identity built in: identity as a library

`kernoid-server` has one Cargo feature per service of section 4 – `mail`, `calendars`, `files`, `relay` – all on by
default. Built without them it is identity alone: instances, tenants, accounts, logins, MFA, passkeys, sessions, groups,
roles, projects, OpenID Connect and SAML (as provider and as client of other providers), SCIM, the login UI, account
settings and administration. Nothing of mail, calendars, files or the relay is compiled in.

A program embeds it like this (sketch):

```rust
let kernoid = kernoid_server::embedded::Embedded::start(config, shutdown).await?;   // migrates, starts its jobs
let program = Router::new().nest("/music", music_routes()).with_state(kernoid.state().clone());
let app = kernoid.router(program);   // kernoid's routes and the program's, behind kernoid's layers
// in the program's handlers:
async fn list(session: kernoid_server::embedded::Session) { session.has_project_role(PROJECT, "librarian").await }
```

- The program's routes pass through kernoid's layers: the client address from trusted proxies (which selects the
  instance), request ids, tracing, limits.
- **Configuration** is kernoid's (`kernoid_config::Config` with its tables `[http]`, `[database]`, `[blob]`, `[oidc]`
  …), as part of the program's configuration or in a file of its own.
- **Permissions** of the program are kernoid's **project roles**: the program names a project (created once per tenant
  through the accounts API), its roles are the program's roles, and `Session` checks them. Tenant roles
  (`tenant_admin` …) keep their meaning.
- **Jobs** (session clean-up, key rotation, ACME) run in the program's process, as the role `worker` would run them.
- **Mail kernoid sends** (codes for registration): with the service `mail` off, kernoid submits it directly to an SMTP
  relay the operator names (`[mail.notification_relay]`, over TLS, with or without login) through
  `kernoid_smtp::client`. Identity alone takes `kernoid-smtp` without its feature `server`. There is no queue and no
  retry: a code that cannot be sent is an error shown to the person.
- kernoid's paths are fixed and the program MUST NOT use them: `/login`, `/app`, `/v1`, `/graphql`, `/oauth/v2`,
  `/oidc/v1`, `/idp`, `/scim/v2`, `/.well-known/…`. The program's routes and kernoid's share one origin.

## 10. The database of a built-in identity

kernoid's tables live in a **schema of their own** in the program's PostgreSQL database (`[database] schema =
"kernoid"`; default `public` for kernoid itself). kernoid's migrations, its two database roles and its grants are
unchanged; the program's tables stay apart.

kernoid's migrations are **one history** for every service: a built-in identity has the (empty) tables of mail and
files too. This lets a kernoid take the schema over later (section 12).

PostgreSQL is required; kernoid's SQL is checked at build time against PostgreSQL.

Rules for the identity crates:

- `kernoid-accounts` knows **services by name only**: an account's services (KPR 0003) are a set of names. What a
  service adds to an account – quotas, grants on mailboxes or files, OpenPGP keys – is used only when the service is
  on.
- Nothing in identity MAY require object storage: account pictures go to `[blob] kind = "database"` where there is
  none (section 5).
- `kernoid-server` keeps every route of a service behind its feature and behind the installation's switch.

## 11. Licences of programs with identity

`kernoid-auth`, `kernoid-server` and everything they depend on from `crates/` are AGPL. A program that builds them in
is distributed under the AGPL as a whole. A program under another licence uses kernoid **beside** it, over OpenID
Connect, with any client library.

## 12. Taking a built-in identity over

A built-in identity becomes a kernoid of its own with PostgreSQL's tools and kernoid's CLI; there is no export format:

1. dump kernoid's schema (`pg_dump --schema=kernoid`) and restore it into the new kernoid's database;
2. configure the new kernoid with the same schema name and main key;
3. run `kernoid migrate`;
4. give the instance its new host as primary domain;
5. point the program at it with `kernoid-auth`, as an application of its project.

Accounts keep their ids (the subject the program sees), passwords and second factors; passkeys are kept where the
WebAuthn RP ID stays the same. The steps are in `docs/building-on-kernoid.md`.

## 13. Building blocks for programs

1. **Usable without kernoid's server.** Accounts, tenants and subjects are opaque identifiers. A block's tables go into
   the program's own database, in a schema of its own (section 10). What connects a block to kernoid – principals, push,
   service accounts – is a bridge a program MAY use, never a requirement.
2. **Two environments.** A block needed both by servers (with PostgreSQL) and by devices (with end-to-end encryption)
   MUST work in both.
3. **Logic in the kit, storage in the server.** What decides – an access check, a cron expression, a retention rule, a
   token bucket, the choice of a channel – is a pure function in a kit crate: MIT, synchronous, no I/O, usable on
   devices and in the browser. What stores and serves – PostgreSQL tables, HTTP, workers – is a server part. A kit
   crate never depends on a server crate (section 1).
4. **Crates and features.** Independent building blocks, and the MIT/AGPL boundary, are separate crates. Optional parts
   of one block are features of its crate. The server parts of the blocks are features of one crate,
   `kernoid-platform`.
5. **Own code before dependencies.** What kernoid can write itself in under 2000 lines is written, from the standards
   and with their test vectors. Established cryptography is the exception.
6. **No foreign code in the process.** Programs give a block their own Rust code through traits; others integrate from
   outside through actions and hooks (KPR 0001).
7. **A block gives the means, not the subject.** A program's domain – its documents, its accounting, its forge – stays
   the program's.
8. **Neutral to any law.** No block names a law, a regulation or an article – not in code, its API or its terms.
   Blocks offer technical functions (retention, holds, export, erasure, evidence); what an operator must keep or erase
   follows from how they configure them.
9. **No telemetry.** What a block counts or records is seen by the operator and the user it concerns, by nobody else.
10. **Declarative rules.** Schemas and rules (access schemas, retention rules) are kept declarative, so that their
    properties can be checked – at run time today, formally later.
11. **Audit.** Security-relevant blocks are part of the external audit before 1.0: access (KPR 0016), the time stamp
    and certificate checks (KPR 0015), crypto-shredding (KPR 0020) and the runner's isolation (KPR 0018).

## 14. The blocks

| KPR | Block | Kit (MIT) | Server (AGPL) |
|---|---|---|---|
| 0015 | evidence packages and time stamps | `kernoid-proof` (with the program `kernoid-proof`) | – (used by `kernoid-server`) |
| 0016 | access by relationships | `kernoid-access` | `kernoid-platform`, feature `access` |
| 0017 | search on the device | `kernoid-search` | – |
| 0018 | jobs, schedules, runners | `kernoid-jobs` | `kernoid-platform`, feature `jobs`; the program `kernoid-runner` |
| 0019 | notifications | a module of `kernoid-client`, `kernoid_shell` | `kernoid-platform`, feature `notify` |
| 0020 | privacy and retention | `kernoid-privacy` | `kernoid-platform`, feature `privacy` |
| 0021 | quotas and limits | – (pure functions in the server part) | `kernoid-platform`, feature `limits` |

kernoid uses the blocks itself: its notices use notifications, its worker jobs, its identity erasure. No part of
kernoid uses search, access or evidence packages; limits are not built yet (**OPEN**).

## 15. Conventions for server parts

- **Table prefix.** Each block's tables carry its prefix – `access_` (grants), `queue_`, `notify_`, `privacy_`,
  `limit_` – so that they live in a program's schema beside its own tables without clashing.
- **Migrations come with the block.** Each block exposes its migrations and the grants its runtime role needs. A
  block's migrations keep a history of their own (its `sqlx.toml` names the history table, `[migrate] table-name`,
  e.g. `_kernoid_access_migrations`, `_kernoid_jobs_migrations`) and are idempotent, so that several blocks live in one
  schema beside the program's own history. In kernoid they are linked into the one history of `kernoid-store`.
- **Queries only through sqlx's checked macros**, each crate with its own `.sqlx`.
- **Least privilege.** Each block names the grants of its tables; no `UPDATE` or `DELETE` it does not need.
- **Async on tokio**, given a `PgPool`, or a transaction where a block takes part in the caller's (KPR 0018).

## 16. Compatibility of the blocks

Before 1.0 a minor version MAY break; the changelog says how to move on. CI SHOULD run `cargo-semver-checks` on every
published crate against its last release, to see breaks before a release. A program SHOULD pin the version it was
built with (`=`).

## 17. What the blocks are not

- A helper for projections over `kernoid-base`'s `log`: programs fold their events differently.
- Recovery by a threshold of persons (shared secrets).
- Documents, accounting, a forge, chat.
- A plug-in sandbox (principle 6).

## 18. The app kit

Each package is a Dart package under MIT in `kit/flutter/`:

| Package | Holds |
|---|---|
| `kernoid_ui` | the design system: `KApp`, `KTheme`/`KTokens`, text input, dialogs, menus, pickers, controls; IBM Plex and Lucide |
| `kernoid_bridge` | the Rust crate `kernoid_bridge` (on the kit's crates) and the Dart code flutter_rust_bridge generates from it; a program's part (`program`); the core of the system file-manager integrations (`provider`). No native build (section 21) |
| `kernoid_native` | the FFI plugin that builds the bridge's crate into kernoid's app with cargokit, and its platform folders. No Dart |
| `kernoid_l10n` | the shared strings of the kit, English and German, as `KernoidLocalizations` |
| `kernoid_shell` | the frame of an app: login (OpenID Connect, app passwords, kept login), the home with its side bar built from features, the account page, appearance, the tray, what the server offers |
| `kernoid_mail` | mail: folders, list, reading (HTML, end to end), writing |
| `kernoid_calendar` | calendars and events |
| `kernoid_contacts` | address books and contacts |
| `kernoid_files` | file stores, drives, sharing, links, versions, vaults, the viewer, folders kept in step, the Dart side of the file-manager integrations |
| `kernoid_credentials` | digital credentials held on the device (KPR 0022, 11) |

kernoid's app repository keeps only what belongs to one app bundle: `lib/main.dart` (which features, which brand),
the platform folders with their native parts (Apple File Provider extension, Android DocumentsProvider, Windows Cloud
Files registration, icons, entitlements), the integration tests, the release workflow and the changelog.

**Strings.** `kernoid_l10n` holds strings shared by the shell, the design system and several features. Each feature
package has its own (`lib/l10n/<feature>_*.arb`, a class `<Feature>Localizations`), reached from the shared ones as
`l.mailText.…`, `l.filesText.…`, without a delegate. A program's feature with strings of its own gives the shell their
delegates (`KFeature.localizationsDelegates`).

## 19. Features of an app

`kernoid_shell` knows no mail, calendar or file. An app hands it a list of features:

```dart
abstract class KFeature {
  String get id;                                   // "mail"
  IconData get icon;
  String label(BuildContext context);
  bool offeredBy(KServer server);                  // from the JMAP session and GET /v1/services
  Widget build(BuildContext context, KAccount account);
}

void main() => runKernoidApp(features: [MailFeature(), CalendarFeature(), ContactsFeature(), FilesFeature()]);
```

- **What an app contains** is fixed at build time; no code is loaded later.
- **What it shows** comes from its server: a feature appears when `offeredBy` returns true – mail when the session
  has `urn:ietf:params:jmap:mail`, files when it has the FileNode capability, and so on (section 4: a service that is
  off is missing from the session and from `GET /v1/services`). Against a kernoid that is identity alone, the app shows
  the account and nothing else.
- **Account sections and session state.** A feature MAY add sections to the account page and keep state while an
  account is signed in (`KFeatureSession`).
- **Without an account.** A feature MAY work on the device alone and say so with `onDevice`; it then has a page and a
  session without an account (`pageOnDevice`, `startOnDevice`). An app with such a feature starts at its home before
  anyone signs in, shows only those features, and puts the login where the account would be (the foot of the side bar,
  the end of the bottom bar). When an account signs in, the home restarts with it: the on-device sessions end, `start`
  and `page` take over, and an on-device feature answers `offeredBy` with `true` whatever the server offers. Signing
  out returns to the home without an account; what a feature keeps on the device stays. A kept login that cannot be
  resumed (offline) leaves the app at that home, with the reason shown at the login. An app whose features all need an
  account starts at the login.
- A **program** writes its own features in its own packages and makes its own app from `kernoid_shell`, `kernoid_ui`
  and whichever of kernoid's features it wants, under its own name, bundle and brand.

## 20. Brand

`runKernoidApp(…, brand: KBrand(…))` names the app: its title per language, its tokens for light and dark (kernoid's
changed with `KTokens.copyWith`, fonts included) and its word mark (`KBrandMark` shows it; kernoid's `KWordmark` is
used without one). What a brand leaves out stays kernoid's.

## 21. One native library per app

An app MUST contain exactly **one** Rust library: two would each carry a standard library and an async runtime, and
clash when linked on iOS. Code generated by flutter_rust_bridge exports fixed global symbols and dispatches by the
function ids of one generation, so two generations cannot share a library either, and a second generation of kernoid's
API would give Dart types that kernoid's feature packages do not accept.

Therefore kernoid's generated API is the only one, and a program's Rust goes through it (`kernoid_bridge::program`):

- kernoid's app uses `kernoid_bridge` as it is. A program's crate depends on `kernoid_bridge` and is built as the app's
  library; kernoid's generated symbols come with it (in both `cdylib` and `staticlib`).
- The program's crate implements `Program` – `call` answers bytes, `watch` sends bytes to a `Sink` – and exports
  `kernoid_programs`, a C function without arguments that registers it (`program::register("<name>", …)`).
- Dart calls it with `programCall`/`programWatch` before anyone signs in, and with `Kernoid.programCall`/
  `programWatch` for an account; then the program's Rust is handed the `Kernoid` of that login. The format of the bytes
  is the program's.
- `runKernoidApp(features: …, library: '<library>')` loads that library (`loadKernoid`): kernoid's `RustLib` from it –
  flutter_rust_bridge's content hash refuses a library built on another version of the bridge – then
  `kernoid_programs`, if present. kernoid's own app names no library.
- **Versions.** `kernoid_bridge` names its dependencies as a library does – minimum versions, the exact ones pinned in
  its `Cargo.lock` – so that a program needing newer versions of shared crates still resolves; only
  `flutter_rust_bridge` is exact, as the generated Dart needs. It names the kit's crates by version, so that a program
  taking `kernoid_bridge` from git and kit crates from crates.io gets each kit crate once. kernoid builds the bridge
  against the kit's paths through `[patch.crates-io]` in the bridge's own `Cargo.toml`, which applies only when the
  bridge's workspace is the root. A program needs no patch of its own.
- A program's crate takes `kernoid_bridge` from git at the tag of the release whose Dart packages the app uses.

**Dart code apart from the native build.** An FFI plugin's crate is built into every app that depends on the plugin.
So `kernoid_bridge` holds the crate and the generated Dart code and is not a plugin; `kernoid_native` builds the crate
into kernoid's app. kernoid's app depends on both; a program's app depends on `kernoid_bridge` and on a plugin of its
own that builds its crate – never on `kernoid_native`. On iOS and macOS the static library is linked with
`-force_load`, so `kernoid_programs` stays in it, and the framework is named after the plugin package; `loadKernoid`
therefore finds the symbols in the process (`ExternalLibrary.process`), which is safe because an app has only one
library with flutter_rust_bridge's symbols. Elsewhere it opens the library by name.

## 22. System file integration

The Apple File Provider, the Android DocumentsProvider and Windows Cloud Files belong to an app bundle; two apps
registering the same account would show it twice. Only **kernoid's** app integrates file stores with the system; the
apps of other programs show files inside the app. The Rust core of these integrations is `kernoid_bridge::provider`;
the Swift and Kotlin around it are in kernoid's app repository.

## 23. Building from two repositories

- **Releases:** kernoid's app depends on the packages by git – this repository at a release tag, with `path:
  kit/flutter/<package>`. kernoid and its app are released together, in one version. The bridge depends on the kit's
  crates by path inside this repository.
- **Development:** a `pubspec_overrides.yaml` in the app repository (not tracked) points every package at a checkout
  of this repository.
- **CI:** this repository checks the packages (`dart format`, `flutter analyze`, `flutter test`, the bridge's Rust
  checks and its generated code); the app repository checks out this repository at `KERNOID_REF` and builds the apps.

## Security considerations

- The licence boundary is also a code boundary: the kit cannot reach server code, so nothing that apps ship depends on
  server internals. A service that is off exposes no routes, ports or jobs, which narrows what an installation
  exposes.
- `kernoid-auth` checks every token against the provider's published keys and refuses unknown key ids until the JWKS
  is fetched again.
- Session ids are stored only as hashes; cookies are HttpOnly and protected against cross-site requests.
- Outbound requests are restricted to HTTPS and public addresses, so an operator-configured provider URL cannot reach
  internal services.
- A program embedding identity shares one origin with kernoid's login UI; it MUST NOT serve content under kernoid's
  paths.
- Access, evidence, crypto-shredding and the runner's isolation are security-relevant and are specified with their own
  security considerations in KPR 0015, 0016, 0018 and 0020. Because blocks are usable without kernoid's server, a
  program that uses one is responsible for the bridge between the block's opaque identifiers and its own accounts.
- An app contains no code loaded after it was built.
- A program's Rust runs in the app's process with the `Kernoid` of the signed-in account; it has that account's access.
- flutter_rust_bridge's content hash prevents loading a library built against another version of the bridge.

## Open questions

- Flutter packages on pub.dev, or only by git reference (section 23).
- Identity on SQLite for very small servers (section 10).
- Identity on SQLite for very small servers: it would need a second backend for every query.
- Moving the pictures of a taken-over identity from `blob_objects` into object storage.
- Whether `kernoid-auth` becomes MIT once an app needs it (apps log in through `kernoid-client`).
- Moving what a service adds to an account (quotas, grants, keys) into the service's crate.
- `cargo-semver-checks` is not yet part of CI.
- Limits (KPR 0021) are not yet implemented.
- A program's library on platforms other than macOS, and in release builds; a program's call with a signed-in account.
- Publishing the packages on pub.dev, or only by git reference.

## References

- RFC 2119, RFC 8174 – key words
- RFC 8785 – JSON Canonicalization Scheme
- OpenID Connect Core 1.0, Discovery 1.0, Back-Channel Logout 1.0, Front-Channel Logout 1.0
- draft-ietf-jmap-filenode – JMAP for files
- KPR 0001, KPR 0002, KPR 0003, KPR 0004, KPR 0005, KPR 0006, KPR 0012, KPR 0013, KPR 0015, KPR 0016, KPR 0017,
  KPR 0018, KPR 0019, KPR 0020, KPR 0021, KPR 0022
