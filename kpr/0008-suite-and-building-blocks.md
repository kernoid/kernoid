<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0008 – Architecture: layers, crates and licences

- **Type:** Informational
- **Status:** Implemented

## Abstract

kernoid is built from building blocks: Rust crates and Flutter packages in one repository. This document defines the
layers they belong to, the crates of each layer, the licence of each part, and the **services** – parts of kernoid an
installation may leave out. Programs build on these blocks; an installation runs only what it wants.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Kit** – everything an app uses: Rust crates and Flutter packages under MIT.
- **Server crate** – a crate used only by servers, under the AGPL.
- **Program** – any software that builds on kernoid's crates, kernoid's own or another.
- **Service** – a part of kernoid an installation may switch off (section 4).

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
| `kernoid-crypt` | cryptography not exclusively one protocol's, each a feature | `spaces` (default) – keys of persons and devices, hybrid post-quantum keys, streams' keys and tokens, signed events (KPR 0010, KPR 0012, KPR 0013), sealed through `seal`; `openpgp` – OpenPGP for mail and vaults (KPR 0006); `pki` – X.509 checked: chains, CRLs, OCSP, CMS; `seal` – XChaCha20-Poly1305 and STREAM; `ece` – Web Push's message encryption (KPR 0007); `password` – password hashing; `otp` – one-time passwords (KPR 0001) |
| `kernoid-blob` | originals by SHA-256; S3-compatible object storage client | |
| `kernoid-mime` | Internet mail messages: reading and writing | |
| `kernoid-markup` | markup languages kernoid reads | `html` – HTML as plain text; `xml` – a strict XML reader |
| `kernoid-pim` | iCalendar, vCard, JSCalendar, JSContact, JMAP patches | |
| `kernoid-spaces` | a device's spaces and their synchronisation through a relay (KPR 0010, KPR 0012) | `vault` – vaults on spaces |
| `kernoid-client` | the Rust SDK: JMAP, files, calendars, contacts, the account, OpenID Connect | `sync` – keeping a folder in step with a file store |
| `kernoid-proof` | evidence packages and time stamps (KPR 0015) | |
| `kernoid-access` | access by relationships (KPR 0016) | |
| `kernoid-search` | full-text search on the device (KPR 0017) | |
| `kernoid-jobs` | schedules, backoff, a job queue on devices (KPR 0018) | |
| `kernoid-privacy` | erasable payloads, retention, holds, export archives (KPR 0020) | |

The Flutter packages are in `kit/flutter/` (KPR 0011).

### 2.2 Server crates (AGPL, `crates/`)

| Crate | What | Features |
|---|---|---|
| `kernoid-config` | configuration, roles, services | |
| `kernoid-store` | PostgreSQL, migrations, the event store and projections (`events`, KPR 0001), sealed object storage, tenant keys | |
| `kernoid-auth` | the relying party of OpenID Connect for other servers (KPR 0009) | |
| `kernoid-platform` | building blocks for programs' servers (KPR 0014) | `access` (KPR 0016), `jobs` (KPR 0018; `service-accounts`), `notify` (KPR 0019), `privacy` (KPR 0020), `limits` (KPR 0021) |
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
| `kernoid-relay` | the relay of spaces (KPR 0010, KPR 0012) | `node` – a server as a node of spaces |
| `kernoid-modules` | modules: connections to one particular outside service | `clamav`, `jitsi` |
| `kernoid-web` | the builds of the login UI and the web app | |
| `kernoid-server` | HTTP, REST, GraphQL, the routes of every service | `mail`, `calendars`, `files`, `relay` |
| `kernoid` | the binary: CLI and roles | |

### 2.3 kernoid's programs

`kernoid-tui` (`tui/`), `kernoid-operator` (`operator/`), and the web packages in `web/` (TypeScript SDK, login UI, web
app). kernoid's own apps live in a repository of their own and are made from the kit's Flutter packages (KPR 0011).

## 3. Repository layout

```
crates/            server crates (AGPL), one Cargo workspace
kit/               the kit (MIT), one Cargo workspace with one lock file
  flutter/         Flutter packages (KPR 0011)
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
relay = true           # hosting end-to-end encrypted spaces (KPR 0010); default: the value of `files`
notifications = true   # one inbox and settings per account (KPR 0019)
```

All are on by default; `relay` follows `files` unless it is set. A service that is off:

- serves **no routes**: its JMAP capabilities are missing from the session, its REST operations answer `404`, its
  GraphQL fields answer `SERVICE_OFF`; WebDAV, CalDAV, CardDAV and the autoconfiguration of mail programs are absent;
- runs **no jobs** and opens **no ports**: its configuration tables (`[smtp]`, `[imap]`) are refused at start with a
  message, and a role only it needs (`smtp`, `imap`, `relay`) does nothing;
- is **not offered**: the web app, the login UI and the administration hide it; `GET /v1/services` (readable by
  anyone) names the services that are on;
- keeps its **tables**: the schema of every service is migrated whatever is on (one history of migrations, KPR 0009).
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
  installation, or by anyone on an open relay (KPR 0010).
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

## Security considerations

The licence boundary is also a code boundary: the kit cannot reach server code, so nothing that apps ship depends on
server internals. A service that is off exposes no routes, ports or jobs, which narrows what an installation exposes.

## Open questions

- Flutter packages on pub.dev, or only by git reference (KPR 0011).
- Identity on SQLite for very small servers (KPR 0009).

## References

- RFC 2119, RFC 8174 – key words
- RFC 8785 – JSON Canonicalization Scheme
- KPR 0001, 0002, 0003, 0004, 0005, 0006, 0009, 0010, 0011, 0012, 0013, 0014, 0015, 0016, 0017, 0018, 0019, 0020, 0021
