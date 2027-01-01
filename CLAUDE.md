<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# CLAUDE.md – kernoid

Notes for working on this repository with an AI assistant – and for anyone new to it. The design is in
`docs/design.md`, the reasons for kernoid in the [whitepaper](https://github.com/kernoid/whitepaper); this file says how the code is laid out and which rules hold.

## Layout

A Cargo workspace; one binary (`crates/kernoid`), one container image (which carries the operator's binary too). The
configuration decides which **roles** a process takes on (`kernoid_config::Role`); add a role there when a component
can run on its own.

| Crate | Depends on | Holds |
|---|---|---|
| `kernoid-config` | kit's runtime | kernoid's own settings: `Config`, `Role`, `Services` (KPR 0008, 4: what an installation runs, checked against `[smtp]`, `[imap]` and `[blob]`). What every program needs – reading settings, `Secret`, errors, logs, serving HTTP – is `kernoid-runtime`'s (`kit/runtime`) |
| `kernoid-sieve` | kit's codec, mime | the Sieve interpreter, kernoid's own, written from the RFCs (not from Stalwart's): `lexer` and `parser` (the grammar of RFC 5228, errors with line and column), `compile` (commands and tests checked against their definitions and the required capabilities), `run` (actions, implicit keep, limits of work, actions, redirects and variables), `matching` (comparators, match types, wildcards with match variables), `message` (what tests read, through kernoid-mime), `vacation` (whom to answer, the reply built with kernoid-mime); `CAPABILITIES` lists what `require` takes; what it asks of the world goes through `Environment` |
| `kernoid-store` | config; kit's blob, crypt, privacy | PostgreSQL pool, `MIGRATOR` (all migrations, one history), `migrate` (owner → runtime grants), `BlobStore` (object storage through the kit's own `kernoid_blob::objects` – in memory, in a folder of the machine or S3 –, or PostgreSQL's `blob_objects` for identity alone – `[blob] kind = "database"`, `BlobStore::open`), `TenantKeys`, `crypto` (the main key's fingerprint, tenant keys wrapped by it, objects sealed bound to path and key number – on the kit's `kernoid_crypt::seal`), `lock` (advisory locks for work one process does at a time), `expected` (JMAP's `ifInState`: checked in the transaction of a call's first change, KPR 0002, 11.1), `garbage` (objects to remove once nothing needs them), `rewrap` (every purpose the main key seals for, `Purpose`, each with a `Place` to count and seal again; `kernoid-server`'s `rewrap` matches them all, so that none is forgotten), `parts` (content of any size streamed in sealed parts of 8 MiB), `scan` (the hook of a malware scanner: content of tenants that switched its module on is scanned as `parts` stores it, mail with `check_bytes` before it is accepted), `policies` (the policies in force of an instance, tenant or place, KPR 0027 – **every rule is read through it, computed by `kernoid_core::policy`, never again elsewhere**), `journal` (journals of changes for every store: types, folding, pages of `*/changes`), `feed` (changes as they happen: `publish` in the transaction – PostgreSQL `NOTIFY` on `kernoid_feed` –, `Feed` for JMAP push and IMAP `IDLE`), **`events`** – the event store: `EventStore`: append with expected sequence, load an aggregate, read all by cursor; `projection::{Projection, Runner}`; erasable members (`erasure`, KPR 0020, 2.3: an event type names them – `DomainEvent::erasable` –, a store with an `Erasure` seals them as it writes and opens them as it reads, `rewrite` brings stored events of a type to their sealed current form – the one change `events` ever sees, by the owner role) |
| `kernoid-platform` | each feature takes its own: store (`notify`, `privacy`), kernoid-auth (`service-accounts`); kit's db, crypt, core and access (`access`), jobs, codec and mime (`notify`), privacy | the server's building blocks for programs, each a feature – usable by any program in its own PostgreSQL or SQLite database, without kernoid's identity – and, always, **`metrics`** (counters, gauges and histograms with labels and descriptions, sent to the process's `Recorder` – kernoid-server's renders Prometheus; a program building kernoid in installs its own): **`access`** (`kernoid_platform::access`, the server side of the kit's `kernoid-access`) – a program's relationship-based access in PostgreSQL or SQLite, on kernoid-db (KPR 0016, 13.2; AGPL, on crates.io, without kernoid's event store or identity; `tables` declares the collections, `access::migrate` runs them): `Grants` – the schema in force (`access_schema`, a new version when its hash changes), tuples with their history (`access_tuples`: added and removed at revisions, never changed), every change (`access_changes`), revisions without gaps in the order of commits (the one object of `access_state`, locked first by a writer); a tuple's id is the revision that added it; `write` admits each change through kernoid-access in the caller's transaction and wakes `Grants::listen`; questions as of a revision, `at_least` waited for, run by feeding kernoid-access's sans-IO evaluation with one batched find per round and direction (`each`); `changed_since`, `prune`. The same tables also as a migration in SQL with its own history (`_kernoid_access_migrations`, `MIGRATOR`); the runtime role's grants are `access_grant_runtime(role)`; **`webhooks`** (`kernoid_platform::webhooks`, KPR 0024, 3; on kernoid-db: `part()`, `migrate`) – subscriptions with sealed secrets, one job per subscription, deliveries in lanes, the log; sending is the caller's `Sender`. Whose they are and which internal event is which public type is `kernoid_accounts::webhooks` (`public`: a new event type has to be decided there, a test asks), sending and wiring `kernoid_server::webhooks`; **`jobs`** (`kernoid_platform::jobs`, the server side of the kit's `kernoid-jobs`) – a durable queue of jobs in PostgreSQL or, with the feature `sqlite`, SQLite (KPR 0018, 3), for kernoid and for programs in their own database, on the kit's `kernoid-db` (KPR 0025: no SQL here; `tables` declares the collections and their versions, `jobs::migrate` runs them – `kernoid migrate` does, after the migrations in SQL): `Queue` (`add` in the caller's transaction – a pool, connection or transaction of sqlx –, `schedule`, claims, leases, retries with the kit's `Backoff`, keys `dedupe`/`exclusive`, schedules' runs made exactly once by a unique index, waking (`NOTIFY jobs_<schema>`), the operator's `list`/`retry`/`cancel`/`pause_schedule`), `worker` (`Worker`, `Handlers`, `JobContext` with heartbeats and cancellation, metrics), `runner` (the runners' protocol as axum routes a program mounts, KPR 0018, 4: `Runners` – who may run jobs: `StaticTokens`, or `ServiceAccounts` with the feature `service-accounts` (kernoid-auth, the project role `runner`) –, `Results` – where results go, per attempt –, `Handover` – the program's word before a job is handed out, KPR 0018, 4.4 –; a job may be bound to the accounts of runners); the same tables also as a migration in SQL with its own history (`MIGRATOR`, `_kernoid_jobs_migrations`), linked into `kernoid-store`'s for kernoid; SQL and declarations agree – `tests/declared.rs` compares columns and indexes, so a change goes into both; `jobs_grant_runtime` names its grants; **`service-accounts`** – runners as service accounts; **`notify`** – notifications (KPR 0019): `Notify` – kinds programs declare (`notify_kinds`), notices sent in the sender's transaction with dedupe by subject, content sealed through a `Sealer` (kernoid: the tenant's key) or sealed by the device, the inbox with its modseq for JMAP (`notify_recipients`, `notify_destroyed`), preferences of tenants and recipients (`notify_preferences`), one-click unsubscribe (`notify_unsubscribe`, RFC 8058); `policy` – pure: the effective setting, `decide`, collection times and quiet hours; `deliver` – push and mail of what is due, collections, retries: taken with a lease, sent outside any transaction, recorded if still held – at least once, with a stable `Message-ID`; the job of a recipient and the minutely look are one path; `tables` – on `kernoid-db`, in PostgreSQL and SQLite; `mail` – the letters, written with kernoid-mime; who recipients are, mail and push are the program's (`Recipients`, `Mailer`, `Pusher`); **`limits`** – limits (KPR 0021), on `kernoid-db` in PostgreSQL and SQLite: `Limits` – `take` (all scopes or none), `record` (abuse limits that block), `take_tokens`, `usage`, `bounds`, `blocks`, `clean_up` –, `store_bound`/`store_block` in the caller's transaction, `calc` – the arithmetic, pure –, `migrate` and `grant` (run by `kernoid migrate`, not by the migrations in SQL); **`privacy`** – privacy and retention (KPR 0020), on `kernoid-db` in PostgreSQL and SQLite: `Privacy::new` in kernoid – events in its event store –, `Privacy::alone` for a program without (`log` – an append-only log of its own; `objects` – any object storage; tables by `migrate_alone`); subject keys wrapped with the tenant's key and the instance's secret of keyed hashes (`keys`), the event store's `EventErasure` (`erasure`; `kernoid_platform::privacy::erasure` for every `EventStore` of a process), requests, holds, retention rules, periods and consents as events with inline read models (`events`), `Privacy`: the flows through the registered `Holder`s – `run_due` is the worker's job –, export archives in object storage, records of erasures without personal data, the list of erased subjects with deleted tenants, sealed with the main key in object storage – written once for many, before an erasure is done – and applied again after a restore (`kernoid migrate`, the worker on start; tenants by `kernoid_server::removal`) |
| `kernoid-accounts` | store, platform (`privacy`, `limits`); kit's codec, crypt, privacy | `Identity`: instance, tenant and account aggregates with inline read models (`instances`, `instance_domains`, `tenants`, `tenant_domains`, `tenant_modules`, `accounts`, `addresses`), `account_passwords`, `DomainName`, `Address`, DNS verification (`TxtLookup`), `authenticate`, sessions, passwords (`password`: the policy, hashes through `kernoid_crypt::password`; `password_link`: one-time links to set one, issued or asked for by mail), `bootstrap` (KPR 0024, 7), TOTP (`mfa`: codes through `kernoid_crypt::otp`, its QR codes drawn by kernoid-codec's `qr`), passkeys (`passkey`: WebAuthn verified by kernoid – `webauthn`, with kernoid-codec's `cbor`, COSE keys read and signatures checked through `kernoid_crypt::cose`; `soft`, a software passkey for tests – feature `soft-passkey` for crates on this one; its own integration tests compile `soft.rs` by path, never a dev-dependency of the crate on itself), groups (`group`), roles and permissions (`role`: built in, a tenant's own, instance roles), projects and authorizations (`project`), app passwords and mail logins (`app_password`), service accounts and their secrets (`service`, KPR 0023, 5), the tokens with which they administer (`admin_token`, KPR 0024, 6), shared mailboxes and drives (`shared`), grants on mail, files and collections (`grants`), quotas (`quota`), a tenant's limits and blocks of sending as its events (`limits`), pages of lists (`page`), idempotency keys (`idempotency`), what must hold in the transaction of a change – rights, stronger accounts, the last administrator, versions – (`guard`: `Identity::under`, `acting`, `at_version`), logins by address, username or contact address (`login`), services and their rules (`services`), registration (`registration`), end-to-end encryption (`openpgp`, KPR 0006: accounts' OpenPGP keys and the protected copies of their secret keys – read through `kernoid_crypt::openpgp` –, mail encrypted on arrival, the tenant's policy and recovery key, what WKD serves), administration with permission checks (`admin`, used by REST and GraphQL alike), personal data of account events sealed (`account::ERASABLE`; `erasable`: the migration of events written before, `AccountHolder` – identity's `Holder`: export, `account.erased`, restriction) – `Identity::with_secrets` gives its store the erasure; policies (`policies`, KPR 0027: who sets which at which level, in what transaction, what nobody may lock themselves out with; programs' declarations; previews) and the overview of security (`overview`); what the LDAP directory of kernoid-passport serves: the tenant's directory (`directory`, `Identity::directory`) and binds of programs (`program_login`) |
| `kernoid-auth` | kit's codec, crypt, db, http | logging in with kernoid – or any OpenID provider – for other programs' servers (KPR 0008, 8; AGPL, on crates.io): `relying` (PKCE login, ID, access and logout tokens, `Principal` with kernoid's `urn:kernoid:tenant` and project roles), `sessions` (`Sessions`, `MemorySessions`, and `DbSessions` on kernoid-db in PostgreSQL or, with the feature `sqlite`, SQLite – `sessions::migrate`), `web` (axum routes `/auth/*`, `Authenticated`, CSRF as kernoid's); and the client of OpenID providers kernoid itself uses: `provider` (discovery, keys, code exchange, ID tokens checked through `kernoid_crypt::jose`: JWS against the provider's JWK Set, claims with `jose::jwt::check`) and `outbound` (HTTPS to public addresses only, unless `Reach` says more) – `kernoid_passport` re-exports both as `external` and `outbound` |
| `kernoid-relay` | kit's core, crypt, db; with `installation` (default: `Relay::new`, `holder`) store and kit's privacy; with `program` config and kit's runtime; with `node` core's `log`, spaces (without SQLite); with `testing` (`testing`: a relay in memory for the tests of other programs) `sqlite` alone | the relay of the foundation (KPR 0012, 14): `Relay` (rosters, streams, their records and originals – large ones through `BlobStore` with garbage, or in what `Relay::with_blobs` names –, requests to join, in `relay_*` on kernoid-db, `tables`: `Relay::new` in kernoid, `Relay::alone` without it, in PostgreSQL or with the feature `sqlite` SQLite; only `around` reads kernoid's other tables; a deactivated account's devices get nothing from a vault, `Around::deactivated`; one writer per space: every transaction writing a space and its streams locks the space's row first – `v2::lock_space` –, and nothing asks the pool for a second connection while it holds a transaction), `router` below `/relay/{scheme}/v2/spaces/{space}/…` (`v2`, KPR 0012: the roster, streams by identity with the hashes of their tokens, records, originals, follow, purge), `Founders` (who founds a space – kernoid-server's `relay::AccountFounders`), `spaces`/`remove_space` for the administration; with the feature `node`, a server as one more node of spaces of streams (KPR 0012, 15): `node::Node`, kernoid-spaces' `StreamBackend` on kernoid-db, in PostgreSQL or, with the feature `sqlite`, SQLite (`node_*`, one database for several nodes by name; `node::migrate` where kernoid's migrations are not) – the state with the node's seed, stream keys, the events read and what waits in its outbox (`node_outbox`) sealed under the node's key with `kernoid_crypt::seal`, bound to node, space, stream and kind (the outbox to space and place); the engine (`Streams<Node>`) is synchronous and runs in `spawn_blocking`, the queries wait through the runtime's handle, `node::InProcess` reaches a relay in the same process and `node::OnlyInProcess` lets only it found spaces (relay and node are tested with `--features node,sqlite`); with the feature `program`, a relay by itself (`program`: configuration, commands, founding keys – hashed, in `relay_founding_keys` –, rate limits, server), which the binary `kernoid-relay` and `kernoid relay-alone` run – it must build with `--no-default-features` (`tests/program.rs`, `scripts/relay-check.sh`); limits of a relay alone are kept in the transaction that writes (`Relay::room`, `charge`), kernoid's quota before it |
| `kernoid-passport` | auth, accounts, platform (`privacy`), store; config with the feature `ldap`; kit's codec, crypt, http, jobs; credentials with `eudi`, markup with `saml` or `eudi` | how kernoid and other software trust each other about people. Always: kernoid as OpenID provider and logging in through other OpenID providers; feature `saml` (on in kernoid-server's default set): SAML 2.0 in both roles, providers people log in with and kernoid as the identity provider of a tenant's services (`saml_app`: a service's settings and its metadata; `saml_idp`: requests, assertions, single logout, keys per tenant) – without it, stored SAML providers and services are kept but refused (`NO_SAML`), the SAML routes, keys and CLI are gone; the client of SCIM 2.0 that keeps a tenant's people in connected services (`provisioning`: `marks` from the events, `sync`, `preview`, `client`; KPR 0023, 9); feature `ldap`: the directory over LDAPv3 (`ldap`, KPR 0023, 4): read only, `ldap::Server` – messages in BER – kernoid-codec's `ber`, definite lengths only (`proto`: both directions, `Codec` for tokio-util), the session (binds over TLS with `kernoid_accounts`' `program_login`, StartTLS, Who am I?), the tree of a tenant with filters, scopes and attributes (`tree`, from `Identity::directory`); feature `eudi` (on in kernoid-server's default set): digital credentials (`credentials`, KPR 0022) on the kit's `kernoid-credentials` – the instance's access and issuing keys, certified by a CA kernoid makes until a chain is imported (`keys`), trust configurations of the instance and purposes and credential types of a tenant as events (`config`), OpenID4VP transactions – request objects, encrypted responses, status lists fetched through `outbound`, results sealed until the starting browser reads them once, logins by credentials linked through a keyed subject key (`verifier`) –, each tenant an OpenID4VCI issuer with DPoP-bound tokens and status lists of the instance (`issuer`), its authorization code flow – PAR, PKCE, the person's consent in the login UI – and wallet attestation per tenant with its challenge endpoint (`authorization`), deferred issuance – types needing an administrator's approval – and the revocation of what accounts no longer active hold (`deferred`, the worker's schedule `kernoid.credentials.revoke_inactive`), trusted lists of ETSI TS 119 612 with their XAdES signature and lists of trusted entities of ETSI TS 119 602 in JSON with their compact JAdES signature, both checked strictly, their anchors cached in `credential_trusted_lists` (`trusted_list`, read by the worker's schedule `kernoid.credentials.trusted_lists`), registration certificates of purposes checked against their queries (`config`), the permission checks (`admin`). `Oidc`: applications (aggregate, in a project), admin functions with permission checks (`admin`), external identity providers of a tenant or the whole instance (`federation`: OpenID Connect via `external` – kernoid-auth's `provider` –, SAML 2.0 via `saml` (feature `saml`) with kernoid's SAML key, encrypted assertions and single logout – its XML kernoid's own, shared with trusted lists in `xml/` (feature `saml` or `eudi`): `xml/dom.rs` (the tree on kernoid-markup's `xml` reader, bounded in bytes, nodes and namespace declarations), `xml/c14n.rs` (Exclusive XML Canonicalization, its work and length in proportion to the document), `saml/xmldsig.rs` (enveloped signatures, verified and made), `saml/xmlenc.rs` (EncryptedAssertion), `xml/keys.rs` (certificates through kernoid-codec's `x509`, the profile's algorithms; keys and signatures kernoid-crypt's – `jose::PublicKey::from_spki`, `verify_fixed`)), outbound requests only to public addresses (`outbound`, kernoid-auth's), signing keys (one aggregate per instance; RS256 through `kernoid_crypt::jose` – `jwt.rs`, `keys.rs`), authorize → finish/decline → token (code, refresh with rotation; client credentials of service accounts, `service`, with `verify_service_token`; the scope to administer, `admin_scope`) → userinfo, revoke, end_session, discovery, JWKS, `clean_up` |
| `kernoid-mail` | store, platform (`limits`), sieve; kit's codec, crypt, mime, privacy | `Mail`: the mail store of each account (KPR 0002) – mailboxes with roles and IMAP UIDs, emails imported with kernoid-mime (raw message sealed in object storage, summary in PostgreSQL), how much an account may send (`sending`, KPR 0021: counted before SMTP submission, JMAP and invitations send), threads (`thread`: a shared message id and the same base subject, never merged), keywords, quotas, the journal of changes (`changes`) for JMAP and IMAP, who may use whose mail (`access`: `Rights`, `Access` from the grants in `mail_access`), full-text search and retention (`search`), mbox (`mbox`), delivery of incoming mail (`deliver`: recipients, duplicates) and Sieve (`scripts`, kernoid-sieve), the queue of outgoing mail (`outbox`, which adds Autocrypt), encryption on arrival and of mail stored before (`e2e`, KPR 0006, 5.2, through `kernoid_crypt::openpgp`), uploads; the PROXY protocol for the mail ports (`proxy`) |
| `kernoid-smtp` | config, store, accounts, mail, passport, groupware (all with the feature `server`, by default); kit's codec; with `server` crypt, mime | `client` (always): the queue's deliveries and `submit`, kernoid's own messages through `mail.notification_relay` where kernoid keeps no mail, so that identity alone – `kernoid-server` takes the crate without `server` – sends codes; `Server`: the MX (KPR 0002, 9) and submission (10.1, `submission.rs`) – the protocol, kernoid's own (`proto`: commands with their parameters – `request` –, the message after `DATA` – only CRLF.CRLF ends it – and `BDAT` – `data` –, replies and `EHLO` – `reply`, which the client reads), the session (`session.rs`, its states – commands, `DATA`, `BDAT`, `AUTH` – fed by `proto`'s receivers), the checks, kernoid's own (`auth`: `spf` with macros and the lookup limits, `dkim` verifying and signing – RSA-SHA256, Ed25519-SHA256, `rsa-sha1` is `policy` –, `dmarc` with DMARCbis's tree walk instead of a public suffix list, `arc` validating and sealing, `iprev`, `results` writing `Authentication-Results` and `Received-SPF`, on `tags` and `message` – raw header fields and their canonical forms; signatures through aws-lc-rs), `dns` (hickory's resolvers – one validating DNSSEC – with caches tests fill), headers and delivery (`message.rs`), the basic spam filter (`spam`), invitations in delivered mail handed to `kernoid-groupware` when DMARC passed or the sender is logged in; sending (10): `outbound` (the worker delivering the queue, with the client `client.rs`), `dkim` (keys and signing), `mta_sts` and `dane` (TLSA records, the strongest digest of each usage and selector, DANE-EE and DANE-TA on `kernoid_crypt::pki::tls`, checked in the handshake by its own rustls `ServerCertVerifier`, `dane::Verifier`; its tests pin what rustls-webpki decided before), `dsn` (bounces), `dns_check`.|
| `kernoid-files` | store; kit's privacy | `Files`: the file store of each account and drive (KPR 0005) – its own store beside the mail store (`file_accounts`: row, modseq, quota), directories and files in `file_nodes` with names unique among siblings and a depth of at most 64 (`node`), the Trash made at the first use, into which `Files::trash` moves for those who do not see it, contents and versions in `file_contents` stored in parts (`content`, `kernoid_store::parts`; uploads taken over, copies share parts), who may do what (`access`: `Rights`, `FileAccess`, `View` from `file_access`) – every change takes the `FileAccess` of whoever acts –, WebDAV locks (`locks`), the journal (`changes`), vaults, whose directory only names a space of the relay and holds nothing (`space_id`), and their members' recovery codes, wrapped (`vault`, KPR 0006, 6; a vault destroyed, the worker removes the space through `relay_space_removals`); stored contents scanned for malware by the worker, again every `rescan_days` – one with malware is not handed out (`scan`); every change is announced on the feed (`kernoid_store::feed`) |
| `kernoid-jmap` | store, platform, accounts, mail, groupware, files; kit's codec, crypt, mime, pim | `Jmap`: JMAP Core and Mail (KPR 0002, 11.1) on the mail store – the session object, requests with result references and limits (`request`), one budget of bytes for what a request copies, loads and answers (`budget`), **the skeleton of the standard methods (`method`: get, changes, query, set, `SetError` – its documentation says how a data type is added; new types go there)**, `shareWith` (`sharing`), instances of recurring objects (`instances`), `Mailbox/*` (`mailbox`), `Email/get`/`parse` (`email`), `Email/query` (`query`, in kernoid, not SQL), `Email/set`/`import` (`email_set`, built with kernoid-mime), threads, identities, submissions, snippets (`other`), blobs (`blob`); JMAP for Contacts (`contacts`) and Calendars (`calendars`) on `kernoid-groupware`, JSContact and JSCalendar through kernoid-pim (`js`; patches through `kernoid_pim::jmap`; `blobId`s of attachments and pictures: `attached`); JMAP for Tasks (`tasks/`: `lists`, `set`, `query`, `notifications`, KPR 0004, 10 to 21; a `Caller` with `tasks_only` reaches these and little else); JMAP for files (`files/`, draft-ietf-jmap-filenode-19: `get`, `query`, `set`, `sharing`, `links`, `vault`; kernoid's `FileVersion/get`, direct writes, downloads in ranges), notifications (`notifications`, KPR 0019, 5: `Notification/*`, `NotificationPreference/*`), principals (`principals`, RFC 9670), kernoid's end-to-end extension (`openpgp`: `OpenPgpKey/*`, `E2eSettings/*`, KPR 0006, 4.3; keys of outside addresses through the server's `KeyDirectory`); push subscriptions (`push`: `PushSubscription/*`, KPR 0019, 10.1; what the server's worker sends, through its `Pusher`); the states a caller hears of (`states`: `Jmap::heard`, `Jmap::states` – **a new data type is added there, too**), compared by the event stream, the WebSocket (kernoid-server's `jmap_watch`) and Web Push (`web_push`); a `Caller` says which services the account has – mail methods need `mail`, a file store needs `files` or a grant; HTTP and the push stream are the server's (`jmap.rs`) |
| `kernoid-imap` | config, store, accounts, mail; kit's codec, mime | `Server`: IMAP4rev2/rev1 (KPR 0002, 11.2) and POP3 (11.3, `pop3`), all kernoid's own – the protocol (`proto`: commands cut from the bytes with their literals and limits in `frame`, the parser `parse` into `request`, sequence sets, modified UTF-7, the writer of responses `response`), the session (`session`), mailbox names (`folders`) and commands on them (`mailboxes`), the selected mailbox with its updates, `FETCH`, `STORE`, `COPY`/`MOVE`, `EXPUNGE` (`selected`), `ACL` (`acl`), `SEARCH` in kernoid (`search`), `SORT`, `THREAD` and quotas (`sort`), flags ↔ keywords (`flags`), what `FETCH` reads from a message – envelope, structure, sections, `BINARY` (`message.rs`) |
| `kernoid-groupware` | mail, store; kit's mime, pim, privacy | `Groupware`: calendars, tasks and contacts of each account (KPR 0004) in its mail store (`kernoid_mail::StoreChange`: the same row, modseq and quota) – calendars and events (`calendar`, `event`), address books and contacts (`addressbook`, `contact`), what tasks add – the default list, one side of a collection, notifications – (`tasks`), what a guest keeps for itself of a shared list (`personal`), iCalendar/vCard parsed and indexed with kernoid-pim (`ical`; the span of an event's instances as a `tstzrange`), content sealed with the tenant's key in PostgreSQL, the journal for JMAP and DAV sync (`changes`), levels of access from `collection_access` (`access`), calendar users (`principal`), import and export (`transfer`), encrypted collections – their entries the apps' OpenPGP messages, refused as plain iCalendar or vCard (`sealed`, KPR 0006, 7); what is attached – contents in object storage that an object's text names, counted anew with every write – (`attachments`, KPR 0004, 20); scheduling (KPR 0004, 7): implicit scheduling and iTIP as pure functions on kernoid-pim's components (`scheduling`, kernoid's own), applied to the store (`itip`), sent as iMIP through the queue or delivered at once to local accounts (`send`), notifications (`notification`) |
| `kernoid-dav` | groupware; kit's codec, markup, pim | `Dav`: CalDAV and CardDAV (KPR 0004, 8.1) – the protocol, kernoid's own from the RFCs (`proto`: request bodies read through kernoid-markup's strict `xml` reader into typed requests – DTDs refused, size and depth bounded –, responses with their preconditions, WebDAV's headers; the files' WebDAV of `kernoid-server` uses it too), paths (`path`), what a path names with the user's level (`node`), properties (`props`), the server (`server`), query filters, partial retrieval and free/busy (`query`, kernoid's own, on kernoid-pim; the names of components, properties and parameters in requests are `proto/names.rs`), the scheduling outbox (`schedule`) |
| `kernoid-runner` | kit's runtime, http (kernoid-platform only for tests) | the binary that runs jobs of a queue on another machine (KPR 0018, 4.3): logs in as a service account (`Credentials`: discovery, client credentials, a new token before the last expires) or with an operator's token, registers, claims by long poll, heartbeats, logs, results; `process` (a command, cleared environment, limits) and `container` (podman or docker, without network unless asked) – `exec`: a job's process group ends with it, containers are removed by name, secrets go through the environment |
| `kernoid-modules` | store; with `jitsi` kit's codec, crypt | the modules: `Module` trait, `Registry` (from `[modules.<name>]`), `Context` (with `Sessions`: the core's logins for a module's routes); feature `jitsi` – the module `jitsi`: meetings (`jitsi_rooms`), HS256 tokens for Jitsi Meet (`kernoid_crypt::jose`), routes below `/modules/jitsi/` that know who is logged in through `kernoid_modules::Sessions` (`kernoid_server::ModuleSessions`); feature `clamav` – the module `clamav`: `ClamAv`, a client of clamd's `INSTREAM` protocol and the `kernoid_store::scan::Scanner` the process sets on its blob store |
| `kernoid-server` | config, store, accounts, passport, platform, smtp (its client alone), modules, web; kit's codec, crypt, embed, http, mime, runtime; with `relay` the relay; with the features `mail`, `calendars`, `files` (default) the service crates; with `saml` (default) kernoid-passport's `saml` – the routes under `/idp/saml/` and the SAML keys in REST and GraphQL; with `eudi` (default) kernoid-passport's `eudi` – digital credentials: `credentials.rs` (REST below `/v1/credentials/`, the wallets' endpoints below `/credentials/` and `/.well-known/`), `graphql/credentials.rs` | router with REST + OpenAPI (utoipa) – the routes of each service apart (`rest`, `rest_mail`, `rest_calendars`, `rest_files`), only those of the installation's services served (`AppState::services`, `GET /v1/services`; GraphQL's fields of a service that is off answer `SERVICE_OFF`) –, GraphQL (async-graphql; `graphql/admin.rs`), the administration routes (`admin/`, extractor `AdminSession`, header `kernoid-tenant`), SCIM 2.0 (`scim.rs`), mail administration for REST and GraphQL (`mail_admin.rs`, `admin/mail.rs`, `graphql/mail.rs`), CalDAV and CardDAV over HTTP (`dav.rs`, logging in like JMAP with `jmap::MailCaller`), registration (`registration.rs`), logins and services (`admin/logins.rs`, `graphql/logins.rs`), identity provider endpoints (`federation.rs`), `openapi()`, `graphql_schema()`, problem details, request ids, metrics (`metrics`: kernoid's recorder of `kernoid_platform::metrics`, Prometheus's text format), trusted-proxy `Client`; `serve` (plain or TLS – kernoid's own loop on hyper-util and tokio-rustls, `kernoid_config::serve::listener`: HTTP/1.1 and HTTP/2 with upgrades, a TLS handshake timeout, graceful shutdown), `serve_with` and `acme` (certificates from an ACME CA, kept in PostgreSQL, served by SNI; the client is kernoid's own, `acme::client`, RFC 8555, its JWS and JWK through `kernoid_crypt::jose`; `acme::serving` puts it together for a process, `kernoid serve` and `Embedded` alike), `certificate_files` (`kernoid_config::serve::certificates`: the mail protocols' certificates from files, `mail.tls`, read again when they change), `jobs` (the background work as schedules and handlers of `kernoid_platform::jobs`: `identity`, and `stores` with one housekeeping per store; `Work` puts them together for the role `worker` and for programs that build kernoid in), `stores` (`Stores`: every store of a process opened from the configuration), `embedded` (kernoid's identity in another program's process, KPR 0008, 9: `Embedded::start_with` with a `Program` – jobs, holders of personal data, without which privacy stays off –, `router_with(program, transfers)`, `serve`, `certificates`, the extractor `Session`), `mail_dns` (the DNS check of mail domains behind a trait, so that identity builds without the mail crates); everything of mail, calendars and files behind the feature `data`, which `mail`, `calendars` and `files` turn on – `cargo clippy -p kernoid-server --no-default-features --all-targets` must stay clean (tests of mail, calendars and files take `required-features = ["data"]`), policies, the tenant's links and its security over REST and GraphQL, and what programs declare and ask (`policies.rs`, `graphql/policies.rs`), files administration – quotas, drives, grants (`files_admin.rs`, `admin/files.rs`, `graphql/files.rs`), WebDAV for files at `/webdav/` (`webdav.rs`, XML and headers through `kernoid_dav::proto`); the Web Key Directory, served and asked (`wkd.rs`, KPR 0006, 4.4); Web Push (`web_push.rs`: messages encrypted through `kernoid_crypt::ece`, VAPID keys per instance – their tokens through `kernoid_crypt::jose` –, the worker waking push subscriptions, notifications' pushes); notifications (`notify.rs`, KPR 0019: accounts as recipients, sealing with the tenant's key, mail through the queue or the relay, the worker, `/v1/account/notifications…`, programs at `/v1/notify/…` with the token of a service account holding the project role `notify`, a tenant's defaults, one-click unsubscribe at `/notify/unsubscribe/{token}`; GraphQL `graphql/notify.rs`); the table of errors for REST and GraphQL (`errors`), `ETag` and `If-Match` (`etag`), idempotency keys (`idempotency`), links to set a password by mail (`password_link`); uploads, direct writes and WebDAV have their own body limit and timeout (transfers) |
| `kernoid-web` | kit's embed | `LOGIN_UI`, `WEB_APP`: the builds of `web/login` and `web/app` as embedded folders (`build.rs`, `kernoid_embed::build`; empty without `pnpm build`); in the repository from `web/*/dist`, in the package on crates.io from a copy in `dist/` that `scripts/web-crate.sh` makes when the release is published (without source maps) |
| `kernoid` | all | `cli/` (one file per area, read by `kernoid_runtime::cli`), `serve.rs` and `worker.rs`; CLI (`serve`, `migrate`, `openapi`, `graphql-schema`, `keys`, `instance`, `tenant`, `account`, `project`, `app`, `signing-key`, `acme`, `mail`, `collections`, `files`), `jobs` (the queue's jobs and schedules on the command line), logging through `kernoid_runtime::logging` and OTLP traces (`otlp`: kernoid's own exporter, a hook of that logger sending protobuf – written with kernoid-codec's `protobuf` – over OTLP/HTTP), passwords read without echo (`no_echo`), roles `api`, `worker` (every worker job safe in several processes), `smtp`, `imap` and `ldap`, one shutdown for all tasks; `MODULES` lists the compiled-in modules |

`web/` (pnpm workspace, AGPL – KPR 0008, 6; Node 26, TypeScript 7) holds the login UI (`web/login`) and the web app (`web/app`: mail, calendar, tasks, contacts, files and notifications over JMAP; the
account and the administration over the REST API, typed from `docs/_data/openapi.json` by openapi-typescript – a dev
tool: `pnpm --filter @kernoid/app run api`, checked in CI – and called through the SDK's
`@kernoid/sdk/openapi`), both Vite + Svelte 5 without SvelteKit. Their icons are copied from Lucide
(`web/app/src/ui/icons.ts`, drawn by `Icon.svelte`: add a new one there, not a package), their typeface IBM Plex Sans
is `web/fonts/` (variable woff2, OFL). kernoid
embeds the builds (the crate `kernoid-web`'s `build.rs`, from `web/login/dist` and `web/app/dist`; served by kernoid-server's `login_ui.rs`) and serves them at `/login` and `/app`; `http.login_ui`/`http.web_app`
name a directory to serve instead (development). The image builds them in a Node stage before the binary. They talk to the server only through the API – never import
server code, and keep dependencies exact (`package.json` without ranges, `pnpm-lock.yaml`), at least two weeks old
(`minimumReleaseAge` in `pnpm-workspace.yaml`) – except the smallest version that fixes a security advisory, taken at
once as for crates (an `overrides` entry, named with the advisory in the commit) –, without install scripts of
dependencies (pnpm's default).
A program that builds kernoid in may put its brand there (`embedded::Program::brand`, `brand.rs`; read by `web/brand.ts`): in texts
people without administration rights read, write `{product}`, never `kernoid`; colours come from `--accent` and its like in the style
sheets, which the brand sets.

`kit/ts` (MIT) is the TypeScript SDK `@kernoid/sdk` – no runtime dependencies, a pnpm workspace of its own with its own
lock file and the same rules as `web/`; `web/login` and `web/app` take its source by path (`link:../../kit/ts`).
Web standards only (`src/` names no Node type); `src/jmap/` is the JMAP client, a data type is an entry of `DataTypes`.
Tests run on a kernoid in memory (`src/testing.ts`, public for the apps' own tests as `@kernoid/sdk/testing`) and, through `scripts/client-check.sh`, on a real one
(`test/server.test.ts`); `scripts/check-docs.mjs` compiles every TypeScript example of `docs/` and the README in full
strictness – what an example takes as given is listed there. `src/openapi.ts` (`@kernoid/sdk/openapi`) is the one REST client
typed after an OpenAPI document, for kernoid's web app and those of other programs, with the calls of openapi-fetch; it
has no counterpart in the Flutter SDK, as its types are TypeScript's. `examples/todo` is what outsiders start from: it uses the package's public names only and no
framework.

`kit/flutter/kernoid_sdk` (MIT) is the Flutter SDK for apps by others, on pub.dev – not part of the app kit, whose packages
neither use it nor change for it. Same parts and names as `kit/ts`: a change to one belongs in the other, and in both
docs pages (`docs/sdk.md`, `docs/flutter.md`). Dart alone – the protocol is JSON over HTTPS, so the bridge's Rust would only
bring a library to build and ship –, dependencies only from the Dart team, given as ranges. Platform code: the login
window and the key store (`darwin/`, `android/` in Java, Linux and Windows through `dart:ffi` in `lib/src/platform/`).
`lib/testing.dart` is a kernoid in memory, public for the apps' own tests; `test/server_test.dart` runs on a real one through
`scripts/client-check.sh`. `example/` is the TypeScript example's app again.

`kit/client` (MIT) is kernoid's Rust SDK `kernoid-client`, async on tokio with `kernoid-http` (rustls on AWS-LC, post-quantum
key exchange preferred): the session, method calls, uploads, downloads and push (`lib.rs`, `push.rs`); mail with
threads, files with versions, sharing and links, calendars with scheduling, contacts (`mail`, `files`, `calendars`,
`contacts`), tasks (`tasks`); events and tasks of encrypted collections in `calendars/sealed.rs` and `tasks/sealed.rs`, on `e2e/sealed.rs` and `instances.rs`: entries stored as the web app (`web/app/src/calendar`, `web/app/src/tasks`) stores them – change both together; HTML mail as text at the screen's width (`Email::text`, through kernoid-markup's `html`); the account's everyday settings over kernoid's own API (`account`); end-to-end encrypted mail and vaults on `kernoid_crypt::openpgp` (`e2e`, `e2e/vault.rs`), vaults on spaces through the foundation's streams (`e2e/spaces.rs`, `Vaults`: their store on the device, members by a recovery code sealed to the account's key, moving an OpenPGP vault onto a space); finding the server through `_jmap._tcp` (`srv`, DNS
messages by hickory-proto, over tokio's sockets); iCalendar and vCard files through kernoid-pim (`transfer`); logging in with OpenID Connect as kernoid's apps do –
PKCE, the built-in client of the apps, the scope `urn:kernoid:data`, refresh (`oidc`; `Client::connect_with_token`,
`set_access_token`). With the feature `keystore`, the system's key store (`kernoid_crypt::keystore`, re-exported: Keychain, Credential Manager, Secret Service; Android's Keystore is Java in kernoid_native) – the terminal app and the bridge of the apps keep their logins there. Tests run
against a recording HTTP server (`tests/`).

**The kit** (`kit/`, KPR 0008, 1) is a **Cargo workspace of its own** with one `Cargo.lock` – the SDK,
`kernoid-pim`, `kernoid-mime`, `kernoid-codec` (binary encodings), `kernoid-http` (HTTP), `kernoid-markup` (markup), `kernoid-runtime` (what programs need to run, below), `kernoid-embed` (web apps in programs, below), `kernoid-dbus` (the session bus of Linux, below), `kernoid-desktop` (notifications and the menu bar, below), the foundation (`kernoid-db`: the database interface with its adapters, below; KPR 0012: `kernoid-core` (with the feature `log` the event log of a space, `kernoid_core::log`), `-blob`, `-crypt` (with the feature `spaces` – on by default, on `seal` – the keys and streams of spaces, with `openpgp` the apps' OpenPGP, with `jose` and `cose` kernoid's one JOSE and COSE, with `pki` checking and issuing X.509, with `seal` kernoid's one sealing, `kernoid_crypt::seal`, with `secret` and `pkce` tokens, lookup hashes, comparing in constant time, keyed hashes, codes and PKCE), `-spaces` (a device's spaces: their store in SQLite and their synchronisation – local first, an outbox sent when the relay is reached, KPR 0012, 10 and 11); with
`vault` vaults on spaces, with `wasm` their web build), the building blocks for programs (KPR 0008: `kernoid-proof`, `kernoid-access`, `kernoid-search`, `kernoid-jobs`, `kernoid-privacy`) and the Flutter packages of `kit/flutter/` (KPR 0008, `kit/flutter/README.md`; not Cargo
members – the bridge's crate `kit/flutter/kernoid_bridge/rust` is a workspace of its own on the kit by path, with its own
lock and `deny.toml`): everything apps use, all MIT. The server takes the
foundation's crates by path too (`kernoid-relay`); rusqlite and sqlx-sqlite both link `sqlite3`, so the server's
lock and the kit's keep one `libsqlite3-sys` both accept (0.40) – the tests of `kernoid-spaces` against a relay run from the kit
(`kit/spaces/tests/streams.rs`, through `scripts/client-check.sh`). Not part of the
server's workspace: that one sets `license = "AGPL-3.0-or-later"` for its crates, and a member could depend on a
server crate by a path without anyone noticing; apart, the kit cannot reach server code at all, and
`scripts/kit-check.sh` (CI's job `kit`) checks that every crate is MIT, that no path leads out of `kit/` and that every
file in it says MIT. Its requirements are minimum versions, as a library's; `kit/Cargo.lock` pins them (at least two
weeks old, `tui/scripts/check-age.py --dir=kit`), and `kit/deny.toml` allows only permissive licences. The server
takes `kernoid-crypt` (with `openpgp`), `kernoid-pim`, `kernoid-mime`, `kernoid-codec` and `kernoid-markup` from it by path. Streams (KPR 0012) are `kernoid_crypt::stream` (with the hybrid keys of
`kernoid_crypt::pq`), `kernoid_spaces::store::streams` and `kernoid_spaces::streams`. The SDK logs in with HTTP Basic (an address and an app password) and sends the
credentials only to the origin it logged in to. The kit's crates are on crates.io, released with kernoid in the same
version (`[workspace.package] version` in `kit/Cargo.toml`) – the job `crates` of `release.yml` publishes them in the order
`kit/scripts/publish-order.sh` gives on a version tag, through crates.io's trusted publishing (workflow `release.yml`,
environment `crates-io`); the apps of `kernoid/apps` take them from there.

The feature `peer` of `kernoid-spaces` is spaces among devices without a relay (KPR 0012, 16 to 22): what is proven and how a
forked roster becomes one line in `kernoid_crypt::stream` (`peer.rs`); the engine beside the relay's in `streams/`
(`peers.rs`: founding, inviting, keys; `judging.rs`: which records are taken; `exchange.rs`: what is asked and answered;
`room.rs`: how much of others' is taken – what does not fit is left, never refused or marked as read),
its tables in `store/peers.rs`; connections in `peer/` (`PeerNode`, threads, no runtime). A rule here has to hold for any
order of arrival: `streams/peers_tests.rs` tries random ones (`KERNOID_TEST_SEED`, `KERNOID_TEST_SEEDS`), and
`kit/client/tests/space.rs` the same for folders. The SDK's feature `peer` is a folder on such a space (`sync/space.rs`, with
`vault/tree.rs`) and a whole device (`sync/device.rs`; its key in `sync/keys.rs`; `sync/room.rs` clears contents – every
rule there has a test for what must stay), which `kernoid-tui sync` (`tui/src/sync.rs`, before any login)
drives; `scripts/peer-check.sh` runs that with real processes, one killed on the way.

The feature `collections` of `kernoid-spaces` (`kernoid_spaces::collections`, KPR 0004, 23) is calendars, task lists and
address books in a space, each a stream: `merge.rs` (the state of an object from the set of its changes alone – changes name what
their author had seen; its random test states the rules a second time, plainly), `object.rs` (which places a change writes;
the times always together), `instances.rs` (recurrences through kernoid-pim). What a reader derives from an event must never
depend on validation that could change between versions: checks are the writer's. `kernoid_client::collections` (feature
`collections`) offers it with the types and names of `calendars`, `tasks` and `contacts`; a change there is due here too.
Tests: `collections/tests.rs` (random devices among peers), `kit/spaces/tests/collections.rs` (the relay, in
`client-check.sh`), `kit/client/tests/collections.rs`; `kit/spaces/tests/guide.rs` is the example the docs show.

The feature `vault` of `kernoid-spaces` (`kernoid_spaces::vault`) is kernoid's vaults on spaces (KPR 0006, 10) on the foundation's streams: the model
(directories and files as streams, `entry`/`gone`/`version` events) and its operations, synchronous. The SDK runs it
off its runtime; with `--features wasm` (and `--no-default-features`: no HTTP client) it is the web app's `WebVaults`, which
`kit/spaces/scripts/build-wasm-vault.sh` turns into `web/vault/dist` (`@kernoid/vault`, not checked in) – SQLite is compiled for the
browser by sqlite-wasm-rs, which needs a clang that knows wasm32 and llvm-ar (Apple's ar writes no WebAssembly objects;
the script takes Homebrew's LLVM on macOS). The web app runs it in a worker (`web/app/src/files/space.worker.ts`):
the relay by synchronous requests, the store kept in IndexedDB. The SDK's sync (`kernoid_client::sync::Folder::sync_all`) and the terminal app
take a `Vaults` too: a vault's entries become paths of the folder, a file's `version` its blob. On devices the store is
kept sealed (`kernoid_spaces::vault::sealed`, `Vaults::open_sealed`) under a key of the system's key store; the file shells'
core (`kernoid_bridge::provider`, `provider/spaces.rs`) is a device of its own, handed its store and the codes with the
login the app keeps for it.

`kit/db` (MIT) is `kernoid-db`, the one interface parts keep their data through (KPR 0025, 3): `model` (collections, fields,
indexes, versions as steps), `op` (operations as values, checked before an adapter sees them), `db` (`Db`, `Tx`,
`transaction!`, lending a program's sqlx transaction), `migrate` (resumable, uses tables a migration in SQL made), and the
adapters `postgres` and `sqlite` (sqlx) and `device` (rusqlite, synchronous), whose statements all come from `sql` –
the only place that builds SQL at run time, from declarations (`&'static str`, checked and quoted) and bound values –, `memory` for
tests, `conformance`: what every adapter passes. Its README says how a part is moved onto it. Its tests in PostgreSQL need
`KERNOID_TEST_DATABASE_URL` and are skipped without.

`kit/jobs` (MIT) is `kernoid-jobs`, the rules of background work shared by devices and servers (KPR 0018, 2): cron
expressions, kernoid's own (`cron`: five or six fields, macros, `L`, `W`, `#`, time zones and daylight saving time by
jiff), schedules and missed runs (`schedule`: `due_runs`), backoff (`backoff`), jobs and outcomes (`job`), and a queue
on devices behind the synchronous trait `Store` (`queue`, run by the program with `run_due`) with SQLite as its store
(`sqlite`, feature `sqlite`, default). The server's `kernoid_platform::jobs` (feature `jobs`) takes it without SQLite.

The feature `sync` of `kit/client` (`kernoid_client::sync`) is the file sync of kernoid's apps: one round (`Folder::sync`) reads the
store's changes (`FileNode/changes`, the whole store when the state is too old), scans the folder (size and modification
time) and decides in `plan` – a pure function with the tests of every case – what to carry over; a change on both sides
keeps the local version as a copy beside the server's; moves stay moves (node ids on the server, inodes here), downloads
go on from where they broke off and large uploads go in pieces (`Blob/upload`), vaults are kept in step with the
account's key (`Folder::sync_with`), and names the file system cannot hold are left out (`Names`). Whatever takes the place of a local file goes through
`place`, which looks again whether it changed; a deletion on the server goes into the trash of the store, seen or not (`files::to_trash`), or it stays – never for good; what touches the disk is `disk`,
shared with `SpaceFolder`. A folder that is gone, another one or empty is refused, never
taken for one whose files were deleted (`home`: its id, its mark `.kernoid-folder`), until the person says so
(`Folder::confirm`). Its state is SQLite
through rusqlite (bundled) outside the folder (`state`, upgraded by `PRAGMA user_version`). `scripts/client-check.sh` runs the
SDK's, its and the TypeScript SDK's tests against a real kernoid (this checkout's binary, a fresh database, objects in memory) – CI does in
the job `rust-live`.

`tui` (AGPL) is the terminal app `kernoid-tui` (ratatui; `docs/tui.md`) on the SDK: what the user writes in their
editor – messages (`src/compose.rs`), events, tasks and contacts (`src/forms.rs`) – and the order of tasks (`src/tasks.rs`) are a library with tests; the screen is
`src/app/` (state and keys: `mod.rs` holds what all share and which keys go where, each area – mail, files, vaults,
sharing, calendar, contacts, tasks, notices, dialogs, mouse … – has a file of its own) and `src/ui.rs` (drawing). The SDK's calls run on a runtime of the app's own
(`kernoid_tui::RUNTIME`): the screen waits for each with `block`, the push stream and transfers run on it in the
background. A **Cargo workspace of its own** like the kit – its dependencies are its own (and stay out of the server's
image: `.dockerignore`), and CI checks it in a job of its own. The password comes from `KERNOID_PASSWORD`, a command or
a prompt (read without echo, `src/system.rs`), never an argument. What it asks of the system is its own code in `src/system.rs` – the console's echo on Windows (on Unix it is `kernoid_runtime::terminal`), the download directory; the app's only unsafe code is there, for Windows (on every other system the crate forbids it). The key store is the SDK's feature `keystore` (`kit/client/src/keystore/`), shared with kernoid's apps: the Keychain through security-framework, the Credential Manager through windows-sys – the kit's only unsafe code, `unsafe_code` is denied instead of forbidden for `kernoid-client` –, elsewhere the Secret Service through kernoid's own synchronous D-Bus client (`keystore/dbus.rs`, tested alone against GNOME Keyring with `rustc --test`). Dependencies are open ranges, pinned by `Cargo.lock`, and at least two weeks old when taken –
`tui/scripts/check-age.py [--fix]` lists the younger ones in `Cargo.lock` (and sets them back); run it after
changing the lock file.

`kit/access` (MIT) is `kernoid-access`, kernoid's relationship-based access (KPR 0016), its own code: the schema
language with its checks – stratified exclusion, `granted by`, validity options, assertions, `never` proven from the
schema's graph (`schema`) –, objects, subjects, tuples with validity and positions (`model`), the evaluation with its
limits – `check`, `explain`, `list_objects`, `list_subjects`; `TooComplex` is never "no" (`eval`, `lib.rs`) –, what a
change must pass (`admit`: `granted by`, the validity options, assertions; `audit` after a change of the schema), the
in-memory store and wrappers (`store`: `Memory`, `Overlay`, `WithContext`), the same questions sans-IO (`sansio`:
`Evaluation`, fed by the caller – `kernoid_platform::access` does with PostgreSQL), proofs and their verification (`proof`, signed
tuples through `kernoid_crypt::signed`), capabilities – links whose tokens are chains of hybrid signatures, only ever
narrowed, revoked through their tuple (`capability`) –, tuples from a log's events of kind `kernoid_access`
(`log::Replay`, late events reordered) and the contextual tuples of a login (`principal`). Its tests compare it with a
naive evaluator on random schemas and tuples (`tests/naive.rs`) and try the attacks of KPR 0016, Security considerations. Kit C
(`kernoid-search`) filters its results with it.
`kit/privacy` (MIT) is `kernoid-privacy`, the rules of privacy and retention (KPR 0020) as pure functions, the
same on a server and a device: erasable payloads – sealed by kernoid-crypt's `seal` under a subject's key, referenced by the hash of
the sealed bytes, erased by destroying the key (`erasable`) –, retention rules and holds (`retention::retained`,
`erasure`: a hold turns an erasure into a restriction), requests with their states and periods (`request`), consents
(`consent`), the `Holder` trait every service implements (`holder`), and the export archive: a manifest of every entry
with its SHA-256 (`archive`, `verify`) in a ZIP by kernoid-codec's writer (its `zip`, re-exported here; `zip::read`
checks archives).

`kit/credentials` (MIT) is `kernoid-credentials`, digital credentials (KPR 0022) as pure functions, kernoid's own
code written from the specifications (nothing of the EUDI reference implementations), on kernoid-crypt's `jose` (and,
with `mdoc`, its `cose`) – it has no JOSE or COSE of its own: SD-JWT and
SD-JWT VC (`sdjwt`, `vc`), token status lists (`status`, JWT and – with `mdoc` – CWT), DCQL (`dcql`), the messages of
OpenID4VP and OpenID4VCI with DPoP (`openid4vp` – also over the Digital Credentials API –, `openid4vci` – the pre-authorized and the authorization code flow with PAR and PKCE), wallet attestation and its challenge (`attestation`, draft-ietf-oauth-attestation-based-client-auth), registration certificates of relying parties and `verifier_info` (`registration`, ETSI TS 119 475 and TS 119 472-2), trust anchors and chains through kernoid-crypt's X.509
checks (`trust`, `kernoid_crypt::pki`), the holder's matching and presenting (`holder`); with the feature `mdoc`, ISO/IEC 18013-5 mdocs on
kernoid-codec's `cbor` (`mdoc`: COSE_Sign1 and COSE_Key through `kernoid_crypt::cose`, the MSO, issuing, presenting, the session transcripts of OpenID4VP,
checked against its example). `testing` (feature) is a certification authority for tests, issuing through `kernoid_crypt::pki::issue`. A credential's URLs are
HTTPS (HTTP only to loopback names, `secure_url`). The SDK's feature `credentials` is the wallet's network steps
(`kernoid_client::credentials`: requests by reference, responses, offers redeemed with a new key per credential),
the bridge's `CredentialWallet` and the Flutter package `kernoid_credentials` the apps' page.

`kit/pim` (MIT) is `kernoid-pim`, kernoid's own library of calendars and contacts, written from the RFCs: content
lines with folding, parameters and quoted-printable (`content`), iCalendar components kept as written (`ical`), times
and durations (`time`), recurrence rules (`recur`) and the instances of an object with its overrides (`expand`), time
zones – IANA, prefixed and Windows names, `VTIMEZONE`s read as POSIX rules and written with yearly `RRULE`s (`tz`) –,
vCard 4.0/3.0/2.1 (`vcard`), JSCalendar and JSContact as JSON with the conversions both ways (`jscalendar`,
`jscontact`), what a Task adds to that and may say (`task`, KPR 0004, 10, 19, 20) and JMAP's PatchObject (`jmap`). Its only dependencies are jiff, serde_json and kernoid-codec (quoted-printable). The server takes it by
path (`kernoid-groupware`, `-dav`, `-jmap`), the SDK through `transfer`.

`kit/mime` (MIT) is `kernoid-mime`, kernoid's own library of Internet mail, written from the RFCs: messages read
with the byte ranges of every part (`message`: RFC 5322 and MIME, multiparts without their closing delimiter, bare line
feeds, nesting cut at `MAX_DEPTH`), header fields cut and read in their forms (`header`; addresses and groups in
`address`, dates in `date`, encoded words of RFC 2047 in `words`, content types and dispositions with RFC 2231 in
`params`), transfer encodings (`transfer`), charsets (`charset`, encoding_rs's WHATWG charsets and UTF-7; text that is
valid UTF-8 is read as such whatever its label), what a reader shows – text, HTML and attachments as RFC 8621, 4.1.4
chooses them (`body`), a part's text with HTML turned into text by kernoid-markup, lines not wrapped
(`PartRef::plain_text`, which search text and Sieve read; previews read `PartRef::preview_text`, the readable text only) –, base subjects (`subject`, RFC 5256 with the markers of other languages) and
messages written (`build`: folding, encoded words, multiparts, attachments, `Date` and `Message-ID`). Its
dependencies are encoding_rs, kernoid-markup (`html`) and kernoid-codec (quoted-printable and the `Q` encoding). Part numbers are the order `MessageRef::parts` gives – the top part first, then document
order, a nested message one part – which JMAP's part blob ids (`p-<email>-<n>`) and the apps' `compose::part` depend
on: never change it. The server takes it by path (`kernoid-mail`, `-imap`, `-jmap`, `-sieve`, `-smtp`, `-groupware`,
`-server`), `kernoid_crypt::openpgp` too.

`kit/core` (MIT) is `kernoid-core`, the core of the foundation: canonical JSON, hashes, identities of spaces, bytes
in base64url (through kernoid-codec's `base64`) and root objects with their type. No I/O. With the feature `policy`
(KPR 0027): `policy` – declarations, levels, what is stricter, `resolve` –, kernoid's own in `policy/kernoid.rs` with their
texts in English and German (a new policy goes there), what a link may do (`policy::links`), and `media`, the one list of
files a browser may show.

`kit/runtime` (MIT) is `kernoid-runtime`, what every program needs to run, each part a feature and none a default – for
kernoid's programs (`kernoid`, `kernoid-relay`, `kernoid-runner`, `kernoid-operator`, `kernoid-tui`, `kernoid-proof`)
and those built on kernoid; it depends on no crate of kernoid and is no async runtime. `cli`: the command line
(`kernoid_runtime::commands! {}` around ordinary enums and structs – doc comments are the help, `#[arg(…)]` names,
environment, defaults –, `cli::parse`); a command is written in one place only. `error`: their error type with context,
in place of anyhow. `read`: settings from TOML and the environment, any prefix (`read`, `text_of`), with `Secret`
(`secret`) and the settings `Tls`, `ForwardedHeaders` and `LogFormat`. `serve`: the HTTP listener, `Client` behind
proxies – which believes one family of headers, `http.forwarded_headers` –, certificates from files, and `gate`, what one
address may ask. `net`: `net::IpNet`, the one type for networks in settings (IPv4 in IPv6 counts as IPv4). `system`: the
user's folders, where the crate `dirs` has them, and the computer's name. `terminal`: `read_hidden`, a password typed without echo, on Unix (rustix) – the server's and the terminal app's. `block-on`: `block_on`, for futures that need no runtime. `logging`: kernoid's own `tracing` subscriber – spans with ids, the filter of `log.filter`/`RUST_LOG`
(targets and levels), lines as text or JSON in tracing-subscriber's former format with terminal controls escaped,
records of the `log` crate, and a `Hook` for exporters (kernoid's OTLP). `log` as a feature is `kernoid-core`'s log of
events, never this.

`kit/embed` (MIT) is `kernoid-embed`, the one way a built web app gets into a program – kernoid's (`kernoid-web`) and those
built on kernoid: `build::folder` in the build script writes the table of the files (`include_bytes!`, an `ETag` for each),
`folder!` takes it in as a `Folder`, and `Web` (feature `axum`) answers requests from it. No dependency but axum, no procedural
macro. A crate of its own and not a feature of `kernoid-runtime`: it is a build dependency, too.

`kit/dbus` (MIT) is `kernoid-dbus`, kernoid's one D-Bus client, written from the specification, blocking, on the standard
library: values and messages (`wire`), the session bus with calls and signals (`Bus`; `Sender` for other threads), objects of
one's own (`Object`, `Bus::serve`), answered whenever the bus waits. kernoid-crypt's key store and kernoid-desktop are built on it. No system bus,
no file descriptors. Its tests on a real bus run with `KERNOID_TEST_SESSION_BUS=1` (`dbus-run-session -- cargo test`; CI's job
`kit`), the key store's against a Secret Service with `KERNOID_TEST_SECRET_SERVICE=1`.

`kit/desktop` (MIT) is `kernoid-desktop`, what programs without a window toolkit want of the desktop: `Notification`, and
`Tray`, an icon with a menu in the menu bar or system tray (`menu`: items with the program's own messages, numbered so that
a line that stays keeps its number and a click on an old menu never means something else; `run`: the main thread's event loop
macOS wants). Linux over kernoid-dbus (`linux/`: StatusNotifierItem and dbusmenu). macOS (AppKit and UserNotifications by
message, on objc2) and Windows (the shell's notification area, windows-sys) are the private modules `macos/` and `windows/`,
the only unsafe code, every block with what it relies on; they offer safe functions alone. Tests: on a
session bus with a panel that is played (`tests/session_bus.rs`, `KERNOID_TEST_SESSION_BUS=1`), in the real menu bar of a Mac
(`tests/menu_bar.rs`, `KERNOID_TEST_DESKTOP=1`); CI only compiles the Windows part. The apps
have it through the bridge (`kernoid_bridge`, `api/tray.rs`), without `run`: Flutter has the main thread's loop, which the
icon joins. The window hidden behind it is `AppWindow` in `kernoid_shell`; on macOS it hides the app, since taking the last
window off the screen ends one.

`kit/http` (MIT) is `kernoid-http`, kernoid's one HTTP client, written from RFC 9110 and RFC 9112 on tokio and rustls:
HTTP/1.1 only, strict framing (`wire.rs`, sans I/O), bodies streamed both ways, a watched keep-alive pool, time limits,
redirects only when asked for and never with credentials to another origin, the environment's proxies (`CONNECT`), JSON
with the feature `json`, `blocking::Client` for programs without a runtime (feature `blocking`). `Client::builder().public_only(true)` and `is_public` are the one rule for requests to where
someone else says (server-side request forgery) – kernoid-auth's `outbound` sets it for the server (`Reach`: private
addresses too, or through a proxy trusted to filter what names resolve to, `trust_proxy`); do not write another. No other HTTP client in any workspace (hyper is axum's and the operator's kube's). OPEN: APNs speaks only
HTTP/2 (KPR 0019); its client comes with it.

`kit/codec` (MIT) is `kernoid-codec`, kernoid's one implementation of encodings, each a feature: `base64` (RFC
4648 – base16 as `hex`, `base32` (with z-base-32, `base32::Z_BASE_32`), base64 and base64url as `base64::{STANDARD, URL_SAFE_NO_PAD, …}`; strict when
reading: no characters outside the alphabet, no wrong padding, no non-zero bits after the last byte; tested against the
RFC's vectors), `der` (a strict reader – definite and shortest lengths, shortest integers, DER's times, no trailing
bytes, nesting bounded, SETs in DER's order – and a writer; `time`, the times it carries), `ber` (BER on `der`'s tags
and writer: lengths in every definite form, indefinite lengths only from `Reader::any` – LDAP reads with
`Reader::definite`), `x509` (certificates, names, public keys, extensions, CRLs and PKCS #10 requests, read and
written – structure only, no signatures; kernoid-crypt's `pki` checks and issues – DANE through its `tls` –, SAML's keys use
it – and PEM both ways, `x509::pem`, RFC 7468), `deflate` (RFC 1951: compressing with each block's own Huffman codes,
inflating with a limit or as it is read, `Inflater` – the ZIP writer and SAML's HTTP-Redirect binding; its frames
`deflate::zlib` and `deflate::gzip`, status lists and what other projects store; `checksum`) and `zip` (APPNOTE 6.3.10 with ZIP64, written as a stream and read whole –
kernoid-privacy's export archive; tested against Python's zlib and zipfile and Info-ZIP's unzip when they are there).
No other DER, X.509, deflate, ZIP or base64 in the server or the kit: x509-cert and miniz_oxide went on 2026-12-20,
the crates `base64` and `hex` with kernoid-codec (they stay in the lock files only through rpgp, sqlx and
other third-party crates). Its X.509 is tested against what x509-cert wrote and read (`kit/codec/tests/x509.rs`,
`kit/crypt/tests/data/certificate`), and with what it refuses. Further features: `cbor` (RFC 8949: a strict decoder with profiles – WebAuthn's, the default, refuses tags and
floats; `Options::DETERMINISTIC` takes only section 4.2.1's form – and an encoder that always writes the deterministic
form; kernoid's passkeys, later ISO mdoc and COSE), `qr` (QR codes, ISO/IEC 18004, for TOTP's setup), `quoted-printable`
(RFC 2045, 6.7 and RFC 2047's `Q`: lenient `decode` – what kernoid-mime and kernoid-pim read with, byte for byte
as before –, `decode_strict`, `encode`), `idna` (UTS #46's ToASCII and ToUnicode, nontransitional, and Punycode,
RFC 3492 – in place of the crate idna in kernoid-smtp, which url and hickory still pull into the server's lock file;
its tables come from Unicode's files for the Unicode version of Rust's `char`, `src/idna/tables.rs` –
`KERNOID_CODEC_WRITE_TABLES=1 cargo test -p kernoid-codec --features idna --test idna` writes it again –, and every
line of IdnaTestV2.txt passes; the files are in `tests/data/unicode`, not packaged), `protobuf` (protocol buffers'
wire format: `Writer` and `Reader`, without schemas; kernoid's OTLP exporter) and `percent` (percent-encoding, RFC
3986, 2.1, with the sets `CONTROLS`, `NON_ALPHANUMERIC`, `NOT_UNRESERVED`, the URL Standard's `FORM` and RFC 8187's
`ATTRIBUTE` or one's own; lenient `decode` as the URL Standard's, `decode_strict`; and `form` –
`application/x-www-form-urlencoded` as the WHATWG URL Standard writes and parses it, and a strict reader). No other
percent-encoding or form encoding in the server, the kit, the terminal app or the bridge: the crates
`percent-encoding` and `form_urlencoded` stay in the lock files only through `url` and other third-party crates –
where code builds query strings through `url::Url`, it may.

`kit/markup` (MIT) is `kernoid-markup`, markup – text annotated with tags or marks: kernoid's one implementation of
each markup language it reads, each a feature, written from its standard, without dependencies but kernoid-codec's `percent` for `markdown`'s
URLs (data formats such as JSON, YAML or TOML do not belong here). `xml`: a strict pull reader of XML 1.0 with namespaces and `escape` – DTDs,
entities but the five predefined ones, processing instructions but the XML declaration, encodings but UTF-8 and
everything beyond the caller's `Limits` refused (DAV's bodies, SAML's messages; see the SAML rule). `html`: HTML as
plain text from the HTML standard's syntax – blocks as lines, lists, quotations and preformatted text kept in shape,
links as `text <url>`, nothing of scripts, styles or the head, nothing run or loaded, linear on any input –, wrapped
at a width (the SDK, the terminal app) or not at all (`to_text(html, None)`: kernoid-mime's `plain_text`, and with it
search text and Sieve) – the full rendering; `to_preview` is a preview's readable text only (no link targets, list
markers, quotation prefixes or rules, one line: kernoid-mime's `preview_text`, mail lists' previews). What the server stores from `html` – previews, search text – is not written again
when the converter changes: a change comes with a test of the message that needed it, and only new mail gets it. `markdown`: kernoid's own CommonMark
0.31.2, written from the specification (not from cmark's, pulldown-cmark's, comrak's or markdown-rs's source) and
tested against all of its examples (`tests/commonmark.rs`; GitHub's extensions – tables, strikethrough, autolinks,
task lists, options off by default – against the GFM specification's, `tests/gfm.rs`): blocks line by line
(`block`), inlines with the delimiter and bracket stacks (`inline`), the document one arena of nodes walked without
recursion (`tree`, `html`, `text` – `to_text` the full plain text with markers, `> ` and link targets, `to_preview` readable text only), every search bounded or remembered so that cmark's pathological inputs stay
near-linear (`tests/markdown.rs`). `to_html` is for showing what others wrote: raw HTML escaped and `javascript:`,
`vbscript:`, `file:`, `data:` URLs dropped unless `Options` say the input is trusted. `markdown/tables.rs` (HTML's
named references from WHATWG's `entities.json`, Unicode's punctuation from kernoid-search's UnicodeData.txt) is
generated – `KERNOID_MARKUP_WRITE_TABLES=1 cargo test -p kernoid-markup --features markdown --test markdown_tables`
writes it again. The maintainer chose to write it although it is over the 2000 lines of "Own code before
dependencies".

`kit/proof` (MIT) is `kernoid-proof`, evidence packages and time stamps (KPR 0015), on kernoid-crypt's `pki` (the
checks of certificates, OCSP and CMS under a token; its certificates, times and `Transport` are taken from `kernoid_crypt::pki`, not re-exported): RFC 3161 with RFC 5816 (`tsp`: request, reply, `Timestamp::check`
step by step, `stamp` through a `Transport` the caller gives – the crate has no HTTP client), time stamps kept as
events of kind `kernoid_timestamp` (`event`; the target is SHA-256 of a signed checkpoint's or head's canonical
encoding, not its event id), the package `.kproof` with its builder (`package`) and `verify` with its `Report` in
German and English (`verify`), a pure function with the caller's `now` (`time`: no clock of its own). The program
`kernoid-proof` (`src/main.rs`) verifies and shows packages. Its tests run against a TSA and an OCSP responder of
their own (`tests/support`: ECDSA and RSA, PKCS #1 and PSS) that break each step of the check; no data of public TSAs
is kept (maintainer, 2026-12-19) – `tests/data` holds only the request OpenSSL writes.
`kit/search` (MIT) is `kernoid-search`, full-text search on the device over what only a device can read (KPR 0017):
words cut by UAX #29's rules for letters and digits, folded with a table generated from UnicodeData.txt (`text`,
`text/tables.rs` – `KERNOID_SEARCH_WRITE_TABLES=1 cargo test -p kernoid-search --test unicode` writes it again for a
new Unicode version of Rust's `char`), German and English stemmers following Snowball's algorithms (`stem`, tested
against Snowball's whole vocabularies in `tests/data/`, which is not packaged), kernoid's query language (`query`: it
never passes text to FTS5's syntax), and the index in the device's database on SQLite FTS5 (`index`: contentless,
`secure_delete`, FTS5's `secure-delete` and `optimize` after removals, so that nothing removed stays in the store's
bytes). Sources: the streams of a device's spaces (`spaces`, with `kernoid_spaces::store::Store::stream_stamps`), vaults
on spaces (`vault`, feature `vault`), decrypted mail (`mail`, feature `mail`). Permissions are the program's:
`Index::search_filtered`. An `Index` borrows the connection – open it for a round or a search.

The feature `openpgp` of `kit/crypt` (MIT, `kernoid_crypt::openpgp`) is the
end-to-end library of kernoid's apps (KPR 0006): an account's OpenPGP key of one of two kinds (`pqc`: v6 with ML-DSA-65+Ed25519 and ML-KEM-768+X25519, RFC 9980; `compatible`: v4 Curve25519), its
protected copies (Argon2 with AES-256-OCB), encrypting and decrypting (`message`), PGP/MIME with header protection and
the encrypted summary (`mime`, messages read with kernoid-mime) – the OpenPGP through rpgp (crate `pgp`, feature `pqc`), nothing of its own; rpgp and kernoid-mime come only with the feature, so the relay and `kernoid-spaces` do without
them. `--features openpgp-wasm` gives the web app's `Keyring` (`src/openpgp/wasm.rs`), which
`kit/crypt/scripts/build-wasm-e2e.sh` turns into `web/e2e/dist` (`@kernoid/e2e`, not checked in; CI's job `kit` and the image's
stage `e2e` build it with wasm-bindgen-cli of the version in the kit's `Cargo.lock`). Homebrew's Rust has no WebAssembly
target – build with rustup's (`PATH=$HOME/.cargo/bin:$PATH`). The kit's `deny.toml` ignores three advisories of rpgp's
dependencies, each with the reason it does not reach kernoid's keys.

The features `jose` and `cose` of `kit/crypt` (MIT) are kernoid's one JOSE and COSE (`kernoid_crypt::jose`,
`kernoid_crypt::cose`, with the keys and algorithms they share in `signing`), written from the RFCs and checked against
their vectors (`kit/crypt/tests/jose.rs`, `cose.rs`; data in `tests/data/`, not packaged): JWS compact and flattened,
JWK and JWK Sets with thumbprints (RFC 7517, 7638, 8037), JWT claims checked with the caller's time and leeway (no
clock of its own, `jose::jwt`), JWE with ECDH-ES and AES-GCM; COSE_Sign1 and COSE_Key on kernoid-codec's `cbor`.
RS/PS/ES/EdDSA and HS, every signature through aws-lc-rs; `none` is never accepted, an unknown `crit` is refused, the
algorithm comes from what the caller expects and the key fits – never from the header alone; points are checked to lie
on their curve, RSA keys are 2048 to 8192 bits, keys with private members are refused when read. No other JWS, JWK or
COSE_Key in the server or the kit – kernoid-credentials, kernoid-passport, kernoid-auth, kernoid-server (ACME, VAPID),
kernoid-modules (Jitsi) and kernoid-accounts (WebAuthn) use it; what they put on the wire is pinned by tests
(`*_stay_as_they_were`, `kit/credentials/tests/wire.rs`). It is part of the external audit before 1.0 – change it only
with review, and with tests of what it refuses.

The feature `pki` of `kit/crypt` (MIT, `kernoid_crypt::pki`) is
kernoid's one check of X.509, on kernoid-codec's structures: certificates and CRLs (`x509`: version 3, the extensions
it understands, chains to anchors the caller gives, RSA PKCS #1/PSS and ECDSA P-256/P-384 with SHA-2 through
aws-lc-rs, nothing weaker; names compared as their encodings), TLS servers' certificates (`tls`: a profile of its own
beside `x509`'s, which does not get weaker – RFC 5280 to an anchor the caller vouches for as a name and a key, RSA,
ECDSA P-256/P-384/P-521, Ed25519, `serverAuth`, name constraints honoured, host names by RFC 6125/9525; DANE's – real DANE-TA chains of mail servers pass it, `kit/crypt/tests/data/dane`,
fetched 2026-12-20: no real anchor or chain needed BER),
OCSP (`ocsp`, RFC 6960: requests with a nonce,
responses of the issuer or its delegated responder, `fetch` through the caller's `Transport`) and CMS `SignedData` of
one signer (`cms`); `der` and `time` are kernoid-codec's, re-exported. kernoid-proof's time stamps, kernoid-credentials'
`trust`, kernoid-passport's credentials and kernoid-smtp's DANE check certificates there – no other chain building in the server or the
kit. Its tests are kernoid-proof's (`kit/proof/tests`: a TSA and an OCSP responder of their own that break each step)
and kernoid-credentials'; part of the external audit before 1.0. Issuing is there too (`pki::issue`): keys, certificates and PKCS #10 requests kernoid makes – the SAML key's, ACME's, the
CAs and keys of digital credentials, kernoid-credentials' test CA, the server's tests – ECDSA P-256/P-384, RSA 2048 and
Ed25519 through aws-lc-rs, the structures kernoid-codec's; it builds, never checks. What it writes stays byte for byte
the same for the same key, serial and input (`pki::issue`'s tests, with `kit/crypt/tests/data/certificate`). Where
`pki` and `jose`/`cose` meet, a certificate's key is a JOSE key (`jose::PublicKey::from_certificate`, `from_spki`,
`to_spki`), and `verify_fixed` checks RSA or ECDSA with a hash named apart from the key (SAML's signatures).
kernoid-proof's own test support writes deliberately broken certificates and does not use `issue`.
The features `secret` and `pkce` of `kit/crypt` are the small pieces every service repeated (`kernoid_crypt::secret`:
random bytes and tokens, `lookup_hash` – the SHA-256 a secret is stored and found by –, `eq` in constant time, `keyed`
– HMAC-SHA-256 –, `below` and `code` without bias; `kernoid_crypt::pkce`: RFC 7636's S256) – kernoid-accounts,
-auth, -passport, -platform, -mail and the SDK use them; what a token looks like around its random part and what a
hash is bound to stay the caller's, and the hashes of what is stored are pinned by tests (`*_stay_as_they_were`).
The Web Key Directory's hash is `kernoid_crypt::openpgp::wkd_hash`. Whom a client names as the sender of an encrypted message, and whether
the signature is theirs, is `openpgp::mime::sender` alone (KPR 0006, 5.4; in the browser `Decrypted.sender`): never the `From` inside.
The features `ece`, `password` and `otp` of `kit/crypt` are procedures not exclusively one protocol's: Web Push's
message encryption (`kernoid_crypt::ece`, RFC 8291 with RFC 8188's `aes128gcm`, both directions – the server's
`web_push.rs` encrypts, apps decrypt), Argon2id password hashes as PHC strings with kernoid's costs
(`kernoid_crypt::password`; identity's hashes – stored hashes must keep verifying, `kit/crypt/tests/password.rs` pins
them – and the cost of the OpenPGP protected copies, whose Argon2 rpgp computes) and HOTP/TOTP
(`kernoid_crypt::otp`); all through aws-lc-rs or RustCrypto's argon2, tested against their RFCs' vectors.

`operator/` (AGPL) is the Kubernetes operator `kernoid-operator` (kube-rs; docs: Operations, Kubernetes): the resource
`Kernoid` (`crd.rs`), what it becomes – a migration Job per image, a Deployment and Service per role, the Secret and
Job of a first set-up – as pure
functions with tests (`resources.rs`), and the loop that applies them server-side (`controller.rs`). It is a **Cargo
workspace of its own**, like the terminal app: kube's dependencies and the mail libraries need versions of the same
crates that do not go together (smallvec), and the server need not carry the Kubernetes client. The image builds it
beside `kernoid` (`/usr/local/bin/kernoid-operator`). `deploy/kubernetes/crd.json` comes from `kernoid-operator crd`,
and CI checks it is current – the Helm chart `deploy/helm/kernoid-operator` carries a copy in `crds/`, which CI
compares too, and lints the chart. Dependencies are open ranges, pinned by `Cargo.lock`, and at least two weeks old
(`tui/scripts/check-age.py --dir=operator`).

The documentation site lives in `docs/` (GitHub Pages, Jekyll with Just the Docs); `docs/_data/openapi.json` and
`docs/api/schema.graphql` come from `kernoid openapi` and `kernoid graphql-schema`, and CI checks they are current –
regenerate them when the API changes, and update the pages with the code. `scripts/openapi-check.sh` checks the REST
description against the specification of OpenAPI, with a pinned validator. The map of crates and KPRs (`docs/map.md`, a poster at
`/map/poster/`) reads `docs/_data/crate_map.json`, which `scripts/crate-map.py` writes from the workspaces and the KPRs –
a new crate needs its place (layer, area) and a new KPR its crates there; CI checks it with `--check`. The page of
the API (`docs/api.md`) shows the operations by tag, as `docs/_data/api_tags.yml` lists them; `scripts/api-tags.py` checks that
none is missing. Code and docs cite
a KPR's sections as "KPR 0002, 12.1" (or by the name of an unnumbered part, "KPR 0019, Security considerations");
`scripts/kpr-refs.py` checks that each names a section the KPR has. Sections keep their numbers and new ones are
appended; when one moves, `scripts/kpr_moves.py` gets its new place and `scripts/kpr-move.py` rewrites the references.

Design decisions are written down as KPRs – *Kerna Protokola Regularo* – in `kpr/` (CC BY 4.0); `kpr/README.md` lists
them, says how they are written and explains words with more than one meaning. Change the KPR with the code: each rule
has one KPR that owns it, the others refer to it. What the code does not do yet is marked **OPEN** there; Rust interfaces
belong to rustdoc, how-tos to `docs/`, later features to `docs/roadmap.md`. Numbers of retired KPRs (0007, 0009, 0010,
0011, 0014) are not used again. Names kernoid defines – JMAP capabilities, scopes, token prefixes, problem types – are
registered in KPR 0024, 10.

## Rules

- **Only PostgreSQL and S3.** No further service may become a requirement (`docs/design.md`, One program). Object storage is
  a folder where there is one machine (`FolderObjects`), else any S3-compatible service, reached through kernoid's own client (`kit/blob/src/objects/s3.rs`: Signature Version 4,
  MIT); Compose uses Garage, and `crates/kernoid-store/tests/s3.rs` and the kit's ignored test
  `objects::s3::tests::against_real_object_storage` run against it.
- **SQL only through sqlx's checked macros** (`query!`, `query_as!`, `query_scalar!`): literal statements, values
  only as bound parameters, checked against the schema at build time. The unchecked functions and `QueryBuilder` are
  forbidden in `clippy.toml` – `kernoid-db`'s adapters alone use them, with a reason; tests that need them (tables that exist only in the test) allow it per file, with a
  reason. The macros read the database from `KERNOID_DATABASE_URL` (every crate's `sqlx.toml`), not `DATABASE_URL` –
  which the tests use at run time and programs building kernoid in may set for their own queries; without it they take
  the offline data. After changing a query, run `cargo sqlx prepare --workspace -- --all-targets` and commit `.sqlx/` – then `scripts/sqlx-crates.sh` (same database) and commit `crates/*/.sqlx`: every crate
  goes to crates.io and builds there outside the workspace, so each carries the queries of its library (all features)
  in its own `.sqlx`; CI runs `scripts/sqlx-crates.sh --check`.
- **Two database roles.** The owner runs migrations; the runtime role serves with only what
  `kernoid_grant_runtime` gives it. A migration that adds a table replaces that function (`CREATE OR REPLACE`) with the complete list of
  grants – least privilege: no `UPDATE`/`DELETE` unless the runtime truly needs it. Connections carry a statement
  timeout and an idle-in-transaction timeout.
- **Mail is data, not events** (KPR 0002): mailboxes, emails and threads are tables changed in transactions that
  take the account's `mail_accounts` row first and record each change in `mail_changes` under the next `modseq`.
  What an administrator decides about mail (quotas, later permissions) is an event. An object is written only after
  `garbage::pending` named it, and the transaction that needs it calls `garbage::keep`; removing an email marks its
  object with `garbage::mark` – object storage is not transactional. **Files** (KPR 0005) are data the same way, in
  their own store (`file_accounts`, `file_changes`) – an account may have files without mail; their content goes
  through `parts` (never whole into memory), and whoever changes a store does it with their `FileAccess`.
- **Content goes through `BlobStore`** and is sealed with the tenant's key (`crypto`: XChaCha20-Poly1305 in STREAM
  chunks, bound to path and key number). Nothing else writes to object storage. Tenant keys live wrapped in
  `tenant_keys`, never in events. Do not invent cryptography: change `crypto` only with review. **kernoid seals with
  one implementation**, `kernoid_crypt::seal` (feature `seal`): XChaCha20-Poly1305 for one message (`seal`/`open`:
  nonce, ciphertext, tag; `seal_detached`/`open_detached` with the nonce apart) and in STREAM segments
  (`seal::chunks`) – the store, kernoid-privacy's erasable payloads, kernoid-spaces' sealed vaults, the relay's node,
  the spaces' records, originals and seals to hybrid keys (`spaces`) and everything sealed with the main key use it; no
  other sealing with a symmetric key. Its STREAM
  construction is kernoid's own (`kernoid_crypt::seal::chunks`, written from Hoang, Reyhanitabar, Rogaway and Vizár 2015, not
  from aead-stream's source) and part of the external audit before 1.0 – change it only with review, with tests of
  what it refuses, and so that the sealed fixtures in `crates/kernoid-store/src/crypto/testdata/` (written by
  aead-stream 0.6.0) keep opening and sealing to the same bytes; never write them again.
- **Modules** (connections to one particular outside service, e.g. Jitsi) live in this repository, are compiled in,
  off by default and switched on per installation and per tenant; a module that is off opens no ports and runs no
  jobs. A module that must act inside a core path does so through a hook of the core crate (as `kernoid_store::scan`
  for `clamav`) that `main` sets from the module – core crates never depend on module crates. There is no way to load foreign code into the process: others integrate from outside through actions and
  hooks (planned before 1.0), which see a public, versioned set of events – never the internal ones.
- **HTTP:** every API operation exists in REST (with `#[utoipa::path]`, so it appears in `/openapi.json`) and in
  GraphQL, with the same permission checks – which live in one place: the `admin_*` functions of `kernoid-accounts`
  and `kernoid-passport` take an `Admin` and check its permissions, again in the transaction of the change (`guard`); handlers only
  translate. Both take their views from `kernoid_server::admin` and their errors from one table (`errors.rs`) – never
  internal details in a response. Lists come in pages (`List`), a `PATCH` is one command, creating and changing answer
  with the object (KPR 0024, 4). Everything read from a body denies unknown members (`#[serde(deny_unknown_fields)]`);
  unknown query parameters are refused from the description (`faults.rs`). `openapi.rs` completes the description –
  what every operation can answer, how it is authenticated –, so a handler describes only what is its own, and one
  without a login says `security(())`. Read the host and client address only from `Client` (it believes forwarded
  headers only from `trusted_proxies`); never build links from the request's host. The routes of a module (below
  `/modules/<name>/`) are its own and documented in `docs/modules.md`.
- **Projections** derive state from events and move their cursor in the same transaction (`projection::Runner`);
  they write only to their own tables.
- **Personal data in events is erasable** (KPR 0020, 2.3): a member of an event that names or identifies a person is
  named in its type's `DomainEvent::erasable` – raise the type's revision when the list changes, and say in
  `DomainEvent::erased` what an erased member reads as. Every `EventStore` of a process carries
  `kernoid_platform::privacy::erasure`; read models stay plain, and an erasure (`account.erased`) clears them.
- **Credentials never go into events** (password hashes, session tokens, client secrets, codes, access and refresh
  tokens, private keys, TOTP secrets, passkey public keys and counters): they live in their own tables,
  written in the transaction of an event that only says they changed. Login failures are one indistinguishable
  `InvalidCredentials`; secrets are read from stdin, never from command-line arguments.
- **No events from unauthenticated requests.** Anything an anonymous caller can trigger (failed logins, throttling)
  is counted in tables, not written as events. Commands called from handlers must be `Send`: inline projections are
  `|c, e| Box::pin(async move { … })` with owned data (`kernoid_store::events::inline` for stored closures).
- **Every event has `instance_id` and `owner`** (the tenant, or the instance for instance-wide aggregates); tenant
  ids and instance ids are UUIDv7. Requests find their instance with `CurrentInstance` (by host, see KPR 0001).
- **Identity and administration are events.** State is derived from `kernoid_store::events`; the `events` table is
  append-only (enforced by triggers). Keep transactions short – an open transaction holds back readers of all events.
- **Migrations** live in `crates/kernoid-store/migrations` and run with `kernoid migrate`, not on start. 0001 to 0012
  make the schema of 0.10.0, one file per domain, the grants last; the queue's file is a link to
  `kernoid-platform`'s, whose migrations of `jobs` and `access` are a file each. Once 0.10.0 is released no file is
  edited any more: every change is a new file with the next number. Code maps errors by the names of constraints and
  indexes: never rename one in passing. A migration cites KPRs like all other text (`scripts/kpr-refs.py`).
- **Secrets** are `kernoid_runtime::Secret` and never logged.
- **Licences:** every file carries `SPDX-License-Identifier` (own code `AGPL-3.0-or-later`); files without a header are
  covered in `REUSE.toml`. Since 2026-11-20 no code of Stalwart is left (`CREDITS.md`). Should code be taken over
  again, it keeps its licence (Stalwart's and Zitadel's: `AGPL-3.0-only`, with the licence text back in `LICENSES/`),
  its copyright and a note of its origin; nothing under `LicenseRef-SEL` – no file, no `SPDX-SnippetBegin` section –
  ever enters (`scripts/check-sel.sh`). Code written while reading Zitadel's source is marked as derived from Zitadel
  and is `AGPL-3.0-only`.
- **Names:** a crate is `kernoid-` and one word (`kernoid-spaces`, not `kernoid-spaces-store`); `scripts/crate-names.py` refuses the names of crates that are gone; what does not fit one
  word is a module of a crate.
- **Commits** are signed off (`git commit -s`, DCO).
- **SAML's XML is kernoid's own** (`kernoid_passport::xml`: `dom`, `c14n`, `keys`; `kernoid_passport::saml`: `xmldsig`, `xmlenc`), written from
  W3C XML Signature 1.1, Exclusive XML Canonicalization 1.0, XML Encryption 1.1 and SAML 2.0 – not from bergshamra,
  xmlsec or samael, whose sources are not to be read for it. It accepts a strict profile and refuses everything else:
  no DTD, entities or processing instructions, unique IDs, one enveloped signature per signed element referencing
  exactly that element, exc-c14n, SHA-2, RSA or ECDSA, keys only from the configured certificates, RSA-OAEP with
  AES-GCM (AES-CBC only inside a signed Response). What kernoid reads comes from the very element it verified – never
  found again by name or ID. Signatures only through kernoid-crypt's keys, ciphers only through aws-lc-rs, certificates through kernoid-codec's `x509`. It is part
  of the external audit before 1.0 – change it only with review, and with attack tests of what it refuses
  (`crates/kernoid-passport/tests/saml_xml.rs`). Trusted lists' XAdES signatures (`credentials::trusted_list`) take the
  same parts under the same rule, with their refusals tested in that module. The XML reader under it and under DAV, `kernoid_markup::xml` (feature `xml`),
  is kernoid's own too, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 – not from quick-xml's source
  – and falls under the same rule (its refusals are tested in `kit/markup/src/xml.rs`).
- **TLS prefers post-quantum key exchange** (KPR 0006, 2): every `rustls` dependency – here, in the terminal app and
  in the operator – takes the feature `prefer-post-quantum` with AWS-LC, and no TLS uses ring;
  `crates/kernoid-server/tests/tls.rs` checks it.
- **Outbound requests** to addresses tenants configure go through `kernoid_passport::outbound` (HTTPS, public addresses
  only, checked for DNS and redirects) – never through a client of one's own. MTA-STS policies use its client
  without redirects; SMTP connections of the queue go only to public addresses (`outbound::is_public`).
- **iCalendar and vCard only through kernoid-pim** (`kit/pim`, MIT) – parsing, writing, recurrences, time zones,
  JSCalendar, JSContact and JMAP patches; no other parsers of these formats, in the server or the SDK. It is
  kernoid's own, written from the RFCs: nothing of calcard, jmap-tools or Stalwart's scheduling enters it (they went
  on 2026-11-20); interoperability fixes come with a test of the file that needed them.
- **Mail authentication and SMTP on the wire are kernoid's own** (`kernoid_smtp::auth`: SPF, DKIM, DMARC, ARC, iprev
  and the headers that report them; `kernoid_smtp::proto`: commands, the message after `DATA`/`BDAT`, replies),
  written from the RFCs – not from mail-auth's or smtp-proto's source – with signatures only through aws-lc-rs and DNS
  only through `kernoid_smtp::Dns`. They are security-relevant and part of the external audit before 1.0: change them
  only with tests – RFC test vectors where the RFC has them, and of what they refuse. Sieve only through kernoid-sieve, which reads
  messages and builds replies through kernoid-mime.
- **Mail messages only through kernoid-mime** (`kit/mime`, MIT) – parsing, header forms, charsets, transfer encodings
  and writing; no other mail parser or builder in the server, the kit or the apps. It is kernoid's own, written from
  the RFCs (nothing of mail-parser or mail-builder), and what kernoid stores or answers from it – IMAP's `ENVELOPE` and
  `BODYSTRUCTURE`, JMAP's properties and part blob ids, search text, base subjects – must stay as it is: a change comes
  with a test of the message that needed it.
- **WebAuthn is kernoid's own** (`kernoid_accounts::passkey::webauthn`, its CBOR read by `kernoid_codec::cbor` in WebAuthn's
  profile, COSE keys and signatures through `kernoid_crypt::cose`), written
  from W3C WebAuthn Level 3, RFC 8949 and RFC 9052/9053; signatures only through aws-lc-rs, no attestation trusted. It
  is part of the external audit before 1.0 – change it only with review, and with tests of what it refuses. No
  OpenSSL anywhere: `cargo tree -i openssl-sys` stays empty.
- **Own code before dependencies** (maintainer, 2026-12-19): kernoid is to be the foundation others build on, so it
  depends on as little as it can. What kernoid can write itself in under 2000 lines is written, not taken as a library
  – from the standards, with their test vectors where they have them. The exception is established, proven
  cryptography (aws-lc-rs, rpgp, ml-kem and the like) – and even there, weigh it. Nor are the interfaces of the ecosystem replaced – serde, tokio, http/hyper, tracing: they are
  what other crates speak, and kernoid's own would cut it off from them. A new dependency names in its commit
  why it is not written here; existing ones are replaced when touched and small enough.
- **Cryptography lives in `kernoid-crypt`** (maintainer, 2026-12-20): every cryptographic procedure that is not
  exclusively part of one protocol's crate is a feature of `kit/crypt` – `seal`, `pki`, `jose`, `cose`, `ece`,
  `password`, `otp`, `secret`, `pkce`, `webhook`, `openpgp`, the spaces' keys –, written once and used by the server, the kit and the apps alike.
  What stays in a domain crate is what belongs to that protocol alone: DKIM and ARC (`kernoid-smtp`), SAML's XML
  signatures and encryption (`kernoid-passport`), SRS (`kernoid-mail`), S3's Signature Version 4 (`kernoid-blob`).
  Before writing a hash, MAC, signature, key agreement or cipher into another crate, look in crypt – random tokens,
  the hashes secrets are found by, comparing them and keyed hashes are `kernoid_crypt::secret`, PKCE is
  `kernoid_crypt::pkce`.
- **Exact versions everywhere:** container images by full tag (`postgres:18.6-alpine3.24`) or by digest where
  there is no tag, GitHub Actions by commit with the version as a comment, Rust via `rust-toolchain.toml`, crates
  via `Cargo.lock` (CI and the image build with `--locked`). New versions are at least two weeks old – except the
  smallest version that fixes a RustSec advisory, taken at once and named with the advisory in the commit (and in
  `SECURITY_FIXES` of `tui/scripts/check-age.py`). The one other exception: Jiff 1.0 (with jiff-sqlx), taken at
  once in place of chrono (unmaintained, RUSTSEC-2026-0543). `cargo deny check` (`deny.toml`, `kit/deny.toml`,
  `tui/deny.toml`, `operator/deny.toml`) fails on known vulnerabilities, licences that do not fit (permissive only for
  the kit) and sources besides
  crates.io; an advisory that does not affect kernoid is ignored there with a reason.
- Facts need a source; what is not settled is marked `OPEN`.

## Releases

A release is a commit of main that main's CI run passed, tagged afterwards – the tag starts `.github/workflows/release.yml`,
which checks nothing again (`ci.yml` does not run on tags and cannot publish: it has no `id-token`):

1. Versions everywhere (`Cargo.toml` of every workspace with its lock file, `web/*/package.json`, `kit/ts/package.json` and its example's – with the SDK's version it names –, `kit/flutter/kernoid_sdk/pubspec.yaml` with a section of that version in its `CHANGELOG.md`, compose, the
   Kubernetes examples, the Helm chart, `kernoid-operator crd`), `kernoid openapi`, and the changelog's section with
   the day of the release – in one commit, pushed to main.
2. Once main's run of that commit passed (its image `sha-<commit>` is on ghcr.io), tag it `vX.Y.Z` and push the tag.
3. `release.yml`: `candidate` finds the images of that commit and checks changelogs, versions, READMEs and licences (`scripts/release-check.sh <version>`, also to run before tagging). Then `approve` waits, once for everything that follows – before it nothing
   carries the version in public: the environment `release` is the only one with reviewers – it must exist with them
   before a tag, GitHub makes a missing one without. `images` gives those same images the version's tags, `chart` pushes
   the chart. `crates` publishes the kit's crates (`kit/scripts/publish-order.sh`), the server's
   (`scripts/publish-order.sh`; it builds the WebAssembly and `web/` first and copies the builds into kernoid-web,
   `scripts/web-crate.sh`, published with `--allow-dirty`), then `kernoid-tui` and `kernoid-operator`; a version
   already on crates.io is skipped. It logs in to crates.io three times, as a token lasts 30 minutes: for the kit, for what
   `kernoid-server` builds on, and from there on. `scripts/publish-crates.sh` publishes each and waits when crates.io's index still shows
   an old copy (cached for up to ten minutes; it stopped 0.11.0 twice). `announce` comes last and makes the release on GitHub from the changelog's section
   (`scripts/release-notes.sh`), a pre-release before 1.0. A crate new to crates.io the maintainer publishes by hand the first time (or
   reserves its name), then sets up trusted publishing for it – repository `kernoid/kernoid`, workflow `release.yml`,
   environment `crates-io`. `npm` stages `@kernoid/sdk` (`kit/ts`) on npm, with provenance; the maintainer makes it
   public on npmjs.com (*Staged Packages*, with 2FA). `pub` publishes `kernoid_sdk` on pub.dev – there is no staging there,
   and a version can only be marked as retracted.

**npm** is set up (2026-12-22): the organisation `kernoid`, the placeholder `@kernoid/sdk` 0.0.0, the environment `npm`, the
trusted publisher – GitHub Actions, repository `kernoid/kernoid`, workflow `release.yml`, environment `npm`, allowed to stage.
After the first release, `npm deprecate @kernoid/sdk@0.0.0` with a word on why.

**pub.dev** is set up (2026-12-22): `kernoid_sdk` belongs to falkOSS's verified publisher `falkoss.org`, its first version is
the pre-release 0.10.0-dev.1; automated publishing takes push events of `kernoid/kernoid` with the tag pattern
`v{{version}}` and requires the environment `pub-dev`.

Every crate of the four workspaces goes to crates.io, so path dependencies carry their version, and dependencies on
crates of the other workspaces (the server on `kernoid-crypt`, `kernoid-pim`, `kernoid-mime`, `kernoid-codec`, `kernoid-http`, `kernoid-markup`; the terminal app on
`kernoid-client`) name the same version as the crates – a release changes them all together. Packages stay small
(`cargo package --list`): no test data outside `src/`, no builds but kernoid-web's. To try a release before tagging:
`cargo publish --workspace --dry-run --locked` in the kit, and in the server's workspace with the kit's crates patched
in (`--config 'patch.crates-io.kernoid-pim.path="kit/pim"'`, the same for -mime, -crypt, -codec, -http and -markup) and `scripts/web-crate.sh`
first, `--allow-dirty` for kernoid-web.

`candidate` waits up to 90 minutes for main's run when the commit and the tag were pushed together, and refuses a tag
on a commit that is not on main.

## The falkOSS starter pack

kernoid follows [falkoss/starterpack](https://github.com/falkoss/starterpack) (`docs/practices.md`): its own
organisation with `.github`, `website`, `brand` (the brand kit – copies of its artwork here are CC BY-ND 4.0),
`whitepaper` and this repository; SPDX and REUSE everywhere, the starter pack's REUSE, DCO and Jekyll workflows
pinned by commit, CI on Linux and macOS. Where kernoid deviates, it has a reason:

- **The software's shape.** Not `core`/`store`/`app`/`api`/`tui` crates but one crate per part of the system
  (identity, mail, files, the protocols, modules) behind roles – kernoid replaces two existing servers and runs as
  separately scaled processes. GraphQL besides REST: decided for the administration API.
- **The apps.** The web app talks JMAP for mail, calendar, contacts and files – only its administration takes types
  from OpenAPI. The kit (`kit/`, MIT) and the terminal app on it (`tui/`, AGPL) are workspaces of their own, not
  crates of the server: they must not reach server code, and the kit goes into app stores with the apps.
- **Files where tools need them.** The API descriptions are in `docs/` (`_data/openapi.json`, `api/`) – Jekyll cannot
  read outside its folder – under MIT as the starter pack's `api/openapi.json` would be; Compose is in
  `deploy/compose/` beside Kubernetes and the test VM.
- **Fuzzing** (`fuzz/`, a workspace of its own – libfuzzer-sys is in no other lock file; `scripts/fuzz.sh`, weekly in
  `fuzz.yml`). Every parser of bytes from outside has a function in its crate's `src/fuzz.rs` (built for tests and with
  `--cfg fuzzing`), which `kit/smoke.rs` also runs on seeded mutations for two seconds in `cargo test`; a new parser
  gets both, and what is found becomes a test of its own. Work and memory grow with the input: nesting, lengths announced
  and repetitions are bounded.
- **macOS CI** takes PostgreSQL from Nix (starterpack's action `nix`): macOS runners have no containers. Its jobs run on
  the project's own Mac if one is online, else on GitHub's (`scripts/ci-mac.sh`; only for main, never for pull requests).
  The own Mac stays between jobs and is shared: a job keeps to its own ports and to `$RUNNER_TEMP`, and stops what it
  started; only the builds stay (`~/Library/Caches/kernoid-ci`).
- **What CI runs.** A newer push cancels the run before it. Where only documentation changed since the last commit that
  passed, only `docs`, `licences` and `stalwart` run and there are no images (`scripts/ci-changes.sh`; a page a test or a
  build begins to read has to be named there). A commit to be released needs its images: it stays the newest on main
  until they are there, and one of documentation alone gets them by starting CI by hand.

## Checks

```sh
cargo fmt --check && cargo clippy --all-targets && cargo test   # tests need DATABASE_URL, see README
(cd kit && ../scripts/kit-check.sh && cargo fmt --check && cargo clippy --locked --all-targets --features kernoid-client/peer,kernoid-client/collections,kernoid-client/credentials,kernoid-credentials/mdoc,kernoid-search/vault,kernoid-search/mail,kernoid-markup/markdown,kernoid-embed/axum && cargo clippy --locked -p kernoid-db --all-features --all-targets && KERNOID_TEST_DATABASE_URL=$DATABASE_URL cargo test --locked -p kernoid-db --all-features && cargo clippy --locked -p kernoid-runtime -p kernoid-http --all-features --all-targets && cargo test --locked -p kernoid-runtime -p kernoid-http --all-features && cargo test --locked --features kernoid-client/peer,kernoid-client/collections,kernoid-client/credentials,kernoid-credentials/mdoc,kernoid-search/vault,kernoid-search/mail,kernoid-markup/markdown,kernoid-embed/axum && cargo test --locked -p kernoid-pdf --features wasm && crypt/scripts/build-wasm-e2e.sh)
cargo clippy -p kernoid-platform --all-features --all-targets && cargo test -p kernoid-platform --all-features   # jobs in SQLite, too
(cd kit/ts && pnpm install && pnpm run check && pnpm test && pnpm run check-package)  # the TypeScript SDK and its example
(cd kit/pdf && scripts/build-wasm.sh && cd web && pnpm install && pnpm run check && pnpm test && pnpm run check-package)  # PDFs in the browser: both builds
(cd kit/flutter/kernoid_sdk && flutter pub get && flutter analyze && flutter test && tool/check_package.sh && cd example && flutter test)   # the Flutter SDK
scripts/client-check.sh   # the SDKs (ONLY=typescript, ONLY=flutter: that one alone) and the sync against this checkout's kernoid (DATABASE_URL, psql)
python3 scripts/licenses.py --check   # the licences each program, the web app and the apps bring along (licenses.toml); web-app and login after `pnpm run build` in web/
scripts/peer-check.sh     # folders without a server: processes of kernoid-tui over the loopback
scripts/relay-check.sh    # the spaces' suites against the relay by itself: SQLite, PostgreSQL, kernoid relay-alone
scripts/profile-check.sh  # identity alone (and later the relay alone) against this checkout's kernoid
scripts/saml-check.sh     # SAML in both roles against pysaml2 (xmlsec1, psql, DATABASE_URL)
scripts/restore-check.sh  # a backup from before an erasure restored: erased again, or brought back (KPR 0020, 4.4)
(cd tui && cargo fmt --check && cargo clippy --locked --all-targets && cargo test --locked)
(cd operator && cargo fmt --check && cargo clippy --locked --all-targets && cargo test --locked)
scripts/semver-check.sh      # breaks in the kit's public interfaces since the last release (cargo-semver-checks 0.51.0)
scripts/fuzz.sh 60           # libFuzzer on kernoid's own parsers, a minute each
scripts/image-check.sh kernoid kernoid:local    # the image's first start, with deploy/compose: bootstrap, mail, a file; kernoid-relay too
scripts/s3-check.sh          # the S3 client's ignored tests against Garage, as deploy/compose runs it (DATABASE_URL, Docker)
nix flake check --no-build --all-systems && nix build --no-link .#kernoid-web.pnpmDeps   # the flake, and the hash of the web build's packages
./scripts/check-sel.sh
cargo deny check && (cd kit && cargo deny check) && (cd tui && cargo deny check) && (cd operator && cargo deny check)    # cargo-deny 0.20.2
docker run --rm -v "$PWD":/data fsfe/reuse:6.2.0 lint
```

## Deviations from falkOSS practices

- `unsafe`: `kernoid-crypt`, `kernoid-desktop` and `kernoid-tui` deny `unsafe_code` instead of forbidding it. Only the
  modules for interfaces of the system that have no safe form allow it: the Credential Manager of Windows
  (`kit/crypt/src/keystore/mod.rs`, feature `keystore`; without it the crate forbids unsafe code), AppKit and
  UserNotifications of macOS and the notification area of Windows (`kit/desktop/src/macos`, `kit/desktop/src/windows`; on
  every other system the crate forbids unsafe code), and the console's echo on Windows (`tui/src/system.rs`; on every other
  system the crate forbids unsafe code).
  `kernoid-pdf` denies it, too: its allocator (`kit/pdf/src/watch.rs`) and the functions its WebAssembly exports by name
  (`kit/pdf/src/wasm.rs`) allow it.
  Of the hayro in the kit (`kit/hayro`, not ours), `hayro-syntax` has one `unsafe` block as it came
  (`page.rs`, a lifetime); our changes there have none.
- `publish`: `hayro`, `hayro-interpret`, `hayro-syntax` and `hayro-font` in `kit/hayro` are copies of hayro's crates with changes
  of ours, and the names on crates.io are hayro's. So `kernoid-pdf`, which stands on them, is not published either: the bridge
  comes from git, and web apps take `@kernoid/pdf` (`kit/pdf/web`), which has the WebAssembly built.
