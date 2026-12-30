<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/kernoid-lockup-on-dark.svg">
    <img src="docs/assets/kernoid-lockup-on-light.svg" alt="kernoid" width="480">
  </picture>
</p>

<p align="center"><b>One core for mail, identity and files – and everything built on it.</b><br>
<sub>a <a href="https://falkoss.org">falkOSS</a> project</sub></p>

**kernoid** is one self-hostable system for an organisation's core: an account is created once and is at the same
time the mailbox, the login for single sign-on and the owner of files. Free software in Rust – everything included.

> **Status:** 0.13.0, a pre-release – identity and single sign-on (OpenID Connect, SAML and OIDC federation, SCIM),
> mail (SMTP, JMAP, IMAP) with end-to-end encryption, calendars, tasks and contacts (CalDAV, CardDAV, JMAP), files (JMAP,
> WebDAV, drives, public links), LDAP for older software, a Kubernetes operator, virus scanning and Jitsi as the first
> modules, a web app with administration and a terminal app; an installation runs only the services it wants, down to
> identity alone or a relay alone; the foundation of end-to-end encrypted spaces and its relay; a kit of crates and
> Flutter packages others build on (on crates.io); service accounts and the building blocks for programs – evidence,
> access, search on the device, jobs, notifications, privacy and retention. For
> trying out and testing: no external security audit yet, and formats may still change ([changelog](CHANGELOG.md)).
> The app for desktop and mobile is an unsigned preview ([kernoid/apps](https://github.com/kernoid/apps)); the first
> stable release, ready for production, comes with it signed once falkOSS is incorporated and holds the app stores'
> developer accounts. How it is designed is in the
> [documentation](https://kernoid.dev/design/), why it exists in the [whitepaper](https://github.com/kernoid/whitepaper).

**Documentation:** [kernoid.dev](https://kernoid.dev) – built from [`docs/`](docs/). **Website:** [kernoid.org](https://kernoid.org).

## What is here

The server's crates (`crates/`, AGPL-3.0-or-later; one Cargo workspace):

| Crate | Content |
|---|---|
| `kernoid` | the program: `serve`, `migrate`, `check-config`, `openapi`, `graphql-schema`, `licenses` and the operator's commands (`bootstrap`, `keys`, `instance`, `tenant`, `account`, `project`, `app`, `signing-key`, `saml-key`, `acme`, `mail`, `collections`, `files`, `credentials`, `relay`, `relay-alone`, `privacy`, `limits`, `jobs`, `webhooks`) – [CLI reference](https://kernoid.dev/cli/) |
| `kernoid-config` | configuration from a TOML file and `KERNOID__…` environment variables; roles and services |
| `kernoid-store` | PostgreSQL (pool, migrations, owner and runtime role), the event store that identity and administration are kept in with the projections that derive state from it (`events`), and object storage, sealed with a key per tenant |
| `kernoid-accounts` | identity: instances, tenants, accounts, domains, logins, passwords, sessions, second factors, passkeys, groups, roles, projects, service accounts, administration with permission checks |
| `kernoid-passport` | how kernoid and other software trust each other about people: the OpenID Connect provider (applications, signing keys, tokens, logout, client credentials of service accounts), logging in with other OpenID Connect providers and – feature `saml` – SAML 2.0 in both roles: providers people log in with, and kernoid as the identity provider of services; connected services: the SCIM 2.0 client; feature `ldap`: the read-only directory over LDAP |
| `kernoid-auth` | logging in with kernoid – or any OpenID provider – for the servers of other programs (on crates.io) |
| `kernoid-platform` | server building blocks in PostgreSQL and SQLite that programs share, each a feature: `access` (the server side of the kit's `kernoid-access`), `jobs` (the server side of `kernoid-jobs`; `service-accounts`: runners as service accounts), `limits` (counts, bounds and blocks), `notify` (notifications), `privacy` (privacy and retention), `webhooks` (signed events for services outside) |
| `kernoid-runner` | a program that runs jobs of a queue on another machine – processes and containers |
| `kernoid-sieve` | the Sieve interpreter (RFC 5228 and extensions) |
| `kernoid-mail` | the mail store of each account: mailboxes, emails, threads, keywords, quotas, the journal of changes, shared mailboxes and grants, search, mbox |
| `kernoid-smtp` | SMTP: the MX (SPF, DKIM, DMARC, ARC, a basic spam filter, Sieve), submission, the queue's delivery with DKIM, MTA-STS and DANE, bounces, DNS checks; a client for identity alone |
| `kernoid-imap` | IMAP4rev2/IMAP4rev1 and POP3 for mail programs |
| `kernoid-groupware` | calendars, task lists and contacts of each account: events, tasks and contacts, sharing, invitations (iTIP/iMIP) |
| `kernoid-files` | the file store of each account and of the tenant's drives: directories, files of any size in sealed parts, versions, sharing, vaults, WebDAV locks |
| `kernoid-dav` | CalDAV and CardDAV, and the WebDAV protocol the files use too |
| `kernoid-jmap` | JMAP Core, Mail, Calendars, Tasks, Contacts, FileNode, principals, notifications and push subscriptions |
| `kernoid-relay` | the relay of end-to-end encrypted spaces, in kernoid or alone (PostgreSQL, SQLite); feature `program`: the program `kernoid-relay`, [a relay by itself](https://kernoid.dev/relay/); feature `node`: a server as one more node of spaces; feature `testing`: a relay in memory for the tests of programs that keep spaces |
| `kernoid-modules` | the interface of modules – connections to one particular outside service, off unless switched on – and the modules as features: `clamav` (virus scanning), `jitsi` (video meetings) |
| `kernoid-web` | the login UI and web app, built, for kernoid-server to serve |
| `kernoid-server` | the HTTP server: REST (OpenAPI at `/openapi.json`), GraphQL (`/graphql`), the administration API, SCIM 2.0, JMAP, WebDAV, ACME; without its default features identity alone, also built into other programs |

The kit (`kit/`, MIT, [KPR 0008](kpr/0008-suite-and-building-blocks.md)): what apps use – kernoid's and those of
programs built on kernoid; a Cargo workspace apart from the server's:

| Crate | Content |
|---|---|
| `kernoid-core` (`kit/core`) | canonical JSON, hashes, identities of spaces – no I/O; feature `log`: the event log of a space – hybrid logical clocks, merging, chains per device, checkpoints |
| `kernoid-runtime` (`kit/runtime`) | what every program needs to run, each a feature: `cli` (its command line, read into its types), `error` (errors with context), `read` and `secret` (settings from TOML and the environment), `logging` (its logs), `system` (the user's folders, the computer's name), `net` (networks of addresses), `serve` (serving HTTP: listener, proxies, limits per address, certificates from files) |
| `kernoid-embed` (`kit/embed`) | a folder, such as a built web app, embedded into a program by its build script and served: media types, ETags, caching, the app's page for its own paths |
| `kernoid-dbus` (`kit/dbus`) | a small, blocking D-Bus client without unsafe code: calls, signals and objects of one's own on the session bus of Linux |
| `kernoid-desktop` (`kit/desktop`) | the desktop for programs of any kind, on Linux, macOS and Windows: notifications, and an icon with a menu in the menu bar or the system tray |
| `kernoid-pdf` (`kit/pdf`) | PDFs as pictures, for files from anywhere: drawn by hayro within limits of time and memory; feature `wasm`: its web build `@kernoid/pdf` (`kit/pdf/web`). Not on crates.io: it stands on a changed hayro ([why](kit/hayro/README.md)) |
| `kernoid-http` (`kit/http`) | kernoid's HTTP client: strict HTTP/1.1, streamed bodies, proxies, public addresses only where a URL is someone else's |
| `kernoid-codec` (`kit/codec`) | encodings, each a feature: base16/32/64, BER, CBOR, DER, X.509 with PEM, deflate, ZIP, IDNA, percent-encoding and forms, protocol buffers, QR codes, quoted-printable |
| `kernoid-markup` (`kit/markup`) | markup, each a feature: a strict XML reader, HTML as plain text, Markdown (CommonMark) as safe HTML or text |
| `kernoid-crypt` (`kit/crypt`) | end-to-end encryption of a space: keys, rosters, streams, signed events; feature `openpgp`: the apps' OpenPGP with post-quantum keys and PGP/MIME, `openpgp-wasm` its web build `@kernoid/e2e`; feature `pki`: X.509 checked – chains to anchors, CRLs, OCSP, CMS |
| `kernoid-credentials` (`kit/credentials`) | digital credentials without I/O: SD-JWT, SD-JWT VC, mdoc, status lists, DCQL, the messages of OpenID4VP and OpenID4VCI ([KPR 0022](kpr/0022-digital-credentials.md)) |
| `kernoid-db` (`kit/db`) | one way to keep data in PostgreSQL and SQLite: declared collections, conditional writes, leases, transactions, migrations; the tests every adapter passes ([KPR 0025](kpr/0025-stores-and-modes.md)) |
| `kernoid-blob` (`kit/blob`) | originals stored by their hash – in memory, in a folder, in S3 (`object`, `s3`) |
| `kernoid-spaces` (`kit/spaces`) | a device's spaces: their store in SQLite and their synchronisation through a relay; feature `vault`: vaults on spaces, feature `wasm`: their web build `@kernoid/vault` |
| `kernoid-mime` (`kit/mime`) | Internet mail messages: parsing, charsets, MIME, writing |
| `kernoid-pim` (`kit/pim`) | iCalendar, vCard, JSCalendar, JSContact: parsing, writing, recurrences, time zones |
| `kernoid-client` (`kit/client`) | the Rust SDK: JMAP for mail, files, calendars, tasks and contacts, push, end-to-end encryption, OpenID Connect; feature `sync`: a folder kept in step with a file store |
| `kernoid-proof` (`kit/proof`) | evidence packages and RFC 3161 time stamps, checked offline; a program of the same name |
| `kernoid-access` (`kit/access`) | who may do what to which object: relationships, a schema language, proofs, capabilities |
| `kernoid-search` (`kit/search`) | full-text search on the device over end-to-end encrypted data |
| `kernoid-jobs` (`kit/jobs`) | jobs and schedules: cron, backoff, missed runs, a queue on devices |
| `kernoid-privacy` (`kit/privacy`) | erasable payloads, retention and holds, requests, consents, export archives |
| `@kernoid/sdk` (`kit/ts`) | the TypeScript SDK for web apps: login, JMAP, synchronisation, push, the session API for login UIs; with an example app |
| `kernoid_sdk` (`kit/flutter/kernoid_sdk`) | the Flutter SDK for apps by anyone, with the parts of the TypeScript one; Dart alone, with an example app |
| `kit/flutter` | the Flutter packages apps are made of ([KPR 0008](kpr/0008-suite-and-building-blocks.md)) – shell, mail, calendar, tasks, contacts, files, design system, strings, the Rust bridge |

Programs and other folders:

| Path | Content |
|---|---|
| `tui/` | the terminal app `kernoid-tui` – mail, files, calendars, contacts and tasks on the Rust SDK; AGPL, a Cargo workspace of its own |
| `operator/` | the Kubernetes operator `kernoid-operator`; AGPL, a Cargo workspace of its own |
| `web/` | the login UI served at `/login`, the web app at `/app` (mail, calendar, tasks, contacts, files, account, administration), and the WebAssembly packages `@kernoid/e2e` and `@kernoid/vault` – AGPL like the server |
| `kpr/` | kernoid's specifications, KPR 0001–0026 ([index](kpr/README.md)) |
| `docs/` | the documentation site (GitHub Pages, Jekyll); `docs/_data/openapi.json` and `docs/api/schema.graphql` are generated |
| `deploy/` | Docker Compose (`compose/`: kernoid, PostgreSQL, [Garage](https://garagehq.deuxfleurs.fr) as object storage; `relay.yaml`: a relay alone, `relay-alone.yaml`: one without accounts, in SQLite), the image of `kernoid-relay` (`relay/`), Kubernetes and the operator's Helm chart, devenv, a public test machine |
| `flake.nix`, `nix/` | packages, a NixOS module and devenv ([NixOS and devenv](https://kernoid.dev/nixos/)) |
| `fuzz/` | libFuzzer targets for kernoid's own parsers ([README](fuzz/README.md)); a Cargo workspace of its own |
| `scripts/` | checks beyond `cargo test` – the SDK against a real kernoid, identity alone, the images' first start, fuzzing, the kit's licences, the query caches of each crate – and the release's publishing |

## Trying it out

```sh
cd deploy/compose
cp env.example .env    # set every value, see the comments there
docker compose up -d   # the released image; docs/getting-started.md says how to run the checkout's code
curl localhost:8080/readyz

# an instance reached under localhost, with a tenant and its administrator
docker compose exec kernoid kernoid bootstrap --host login.example.localhost --domain firma.example \
  --administrator alice@firma.example   # prints a link: set alice's password there
curl -H 'Host: login.example.localhost' localhost:8080/v1/instance

# log in, look at the session, log out
curl -H 'Host: login.example.localhost' -H 'content-type: application/json' \
     -d '{"address": "alice@firma.example", "password": "…"}' localhost:8080/v1/sessions
curl -H 'Host: login.example.localhost' -H 'Authorization: Bearer ks1.…' localhost:8080/v1/sessions/current
curl -X DELETE -H 'Host: login.example.localhost' -H 'Authorization: Bearer ks1.…' localhost:8080/v1/sessions/current

# an OpenID Connect client
docker compose exec kernoid kernoid project add <tenant> --name Portal
docker compose exec kernoid kernoid app add <project> --name App --redirect-uri https://app.example/callback
curl -H 'Host: login.example.localhost' localhost:8080/.well-known/openid-configuration
```

## Development

Rust 1.99.1 (`rust-toolchain.toml`; the code needs at least 1.94) and Docker – no OpenSSL. Building needs no
database: SQL is checked at build time against the query cache in `.sqlx/`. The tests need PostgreSQL and a role that may create
databases and roles; each test creates its own database:

```sh
docker run -d --name kernoid-pg -e POSTGRES_USER=kernoid -e POSTGRES_PASSWORD=kernoid -p 5432:5432 postgres:18.6-alpine3.24
export DATABASE_URL=postgres://kernoid:kernoid@localhost:5432/kernoid
export KERNOID_DATABASE_URL=$DATABASE_URL   # what sqlx's macros check queries against (sqlx.toml)
cargo test
```

After adding or changing a query, update the cache against a migrated database and commit `.sqlx/`:

```sh
cargo sqlx migrate run --source crates/kernoid-store/migrations
cargo sqlx prepare --workspace -- --all-targets
scripts/sqlx-crates.sh                                                   # each crate's own .sqlx, for crates.io
```

The kit, the terminal app and the operator are Cargo workspaces of their own (`kit/`, `tui/`, `operator/`); the web
part (`web/`) needs Node 26 and pnpm. [Contributing](https://kernoid.dev/contributing/) has the commands for each.

Every change is checked by CI: formatting, `cargo clippy`, that the query caches match queries and schema, the tests
of every workspace, the SDK against a real kernoid (`scripts/client-check.sh`), identity alone
(`scripts/profile-check.sh`), that the images start and work (`scripts/image-check.sh`), the dependencies
(`cargo deny`), [REUSE](https://reuse.software) compliance and `scripts/check-sel.sh`, which keeps code under the
Stalwart Enterprise License out of the repository.

## The name

```
Kern    German      → core
kerno   Esperanto   → core
kerno + id          → kernoid
kern0id, 0 as o     → kerno.id
kern0id, without 0  → kern.id
kernoid, OIDC       → OpenID Connect
```

*Kern* is German for core, and *kerno* is Esperanto for core. Both are in the wordmark `kern0id`: read the 0 as
an o and it says **kerno.id**, leave it out and it says **kern.id** – the core, with identity; the dot in the 0 is
the dot of the domain. kernoid joins the two: *kerno* and *id*. The *oid* also winks at OpenID Connect (OIDC), the
protocol kernoid logs people in with, and, as an aside, at mathematics: the kernel of a map, and *-oid* as in monoid –
kernel and monoid make kernoid.

## Contributing

Issues and pull requests are welcome – see [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the
[Developer Certificate of Origin](https://developercertificate.org) (`git commit -s`); there is no contributor licence
agreement. Security problems: [SECURITY.md](SECURITY.md).

## Licence

- kernoid's own code: [GNU AGPL-3.0-or-later](LICENSE).
- The kit in `kit/` – what apps use: the Rust and the TypeScript SDK, the end-to-end library, the foundation, the building blocks for
  programs and the Flutter packages –: [MIT](LICENSES/MIT.txt), and nothing else ([KPR 0008](kpr/0008-suite-and-building-blocks.md), 6). The
  login UI and web app in `web/` and the terminal app in `tui/` are AGPL-3.0-or-later like the server.
- The KPRs in `kpr/` and the documentation's text in `docs/`: [CC BY 4.0](LICENSES/CC-BY-4.0.txt); the API
  descriptions (`docs/_data/openapi.json`, `docs/api/`) [MIT](LICENSES/MIT.txt), so that clients may be generated from
  them.
- kernoid started from code of Stalwart and from Zitadel's concepts; since 2026-11-20 everything is kernoid's own,
  written from the RFCs – [CREDITS.md](CREDITS.md) tells the history. Code taken over again would keep its licence
  (the GNU AGPL-3.0-only) and be marked in every file.
- Copies of the logo and icons from [kernoid/brand](https://github.com/kernoid/brand) (`docs/assets/`, the web apps'
  `public/`): [CC BY-ND 4.0](LICENSES/CC-BY-ND-4.0.txt) – passed on unchanged.
- The name and logo "kernoid" are not covered by these licences; they belong to falkOSS – Falcon Lake Open Source
  Software gUG (haftungsbeschränkt) i. G.
