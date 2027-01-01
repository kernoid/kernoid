<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Changelog

What changes from release to release, for those who run kernoid and those who build on it. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org) –
before 1.0, a minor version (0.2) may change the API and the configuration, and says how to upgrade here.

## [Unreleased]

### Added

- **Programs can show who has access to them.** A service account with the new project role `kernoid.access.read` reads who holds
  which role in its program's own project – people and service accounts, directly or through which group, deactivated or not – and
  nothing else of the directory; `directory.read` is no longer needed for that. With `kernoid.access.email` it sees email addresses,
  too. REST `GET /v1/program/access`, GraphQL `programAccess`, in Rust `kernoid_auth::program`; in the web app a project has the
  section *Programs that may read this list*
  ([Administration](https://kernoid.dev/administration/#programs-that-show-who-has-access)).
- `kernoid project set-role`, `authorizations`, `authorize` and `unauthorize`: project roles on the command line.
- The web app gives project roles to service accounts, too.
- `Streams::catch_up` (`kernoid-spaces`) synchronises a space for programs that take no report. Vaults use it.

### Fixed

- **Spaces: what a synchronisation has to tell is not lost when it breaks off** (`kernoid-spaces`). `Streams::sync` returns it with
  the next report, once: devices that came in with an invitation (`StreamsReport::added`), entries the relay refused for good
  (`rejected`), new streams, and what was received, sent, passed over or is missing. The same goes for what is read before a
  change – permissions, groups, removing a device – and by `Streams::read_on`; counts can be higher than what the one call did.
  An entry whose refusal was the error of `Streams::write` is not named again. Nothing is to be done; a program that must not miss
  a device that came in, even if it ends before it has read the report, asks `Streams::came_with` for the devices of the roster.

## [0.14.1] – 2027-01-02

**There is no release 0.14.0:** it was tagged, but no image, crate or package with that number came out. 0.14.1 takes its place and
brings all its changes; they are listed here together. Whoever built from the tag `v0.14.0` should go on to 0.14.1, too.

**Update soon – servers, relays, apps and programs on `kernoid-spaces`.** This release makes showing mail and files of others safer, and spaces no
longer go along with false times. A server is upgraded as always: a backup, `kernoid migrate`, the new version
([Operations](https://kernoid.dev/operations/#upgrading)). Until then, prefer the normal view of an email to the original one, and
save files of others instead of opening them in the browser.

Nothing is stricter by itself, but for new passwords: those that are easy to guess are refused
(`passwords.refuse_guessable`; the installation can switch it off).

**Before programs on `kernoid-spaces` are updated:** if a device of a space ever had a wrong clock, entries can **seem to be missing
afterwards, those of other members too**. Earlier versions went along with a time far ahead and dated everything after it the
same way. Such entries are no longer shown until that time has come. Nothing is deleted. A program has to say
so, above all if it adds something up: every synchronisation names them (`StreamsReport::ahead`), and `Streams::log` gives them.
Update all devices of a space: an earlier version goes along with false times as before.

**Upgrading a program that builds on the crates:**

1. Take `log(…)?.shown` where the program took the log, and say what is in `held_back`.
2. If it calls `write_events`: take `seq` and `prev` from `Streams::chain_head`, and the time from `shown` alone.
3. Give a `match` on `SyncError` an arm for the rest, and do not make a `StreamsReport` by its fields.
4. Say what `StreamsReport::ahead` names after a synchronisation. For vaults `vault::held_back` says it, for collections
   `Contents::held_back`, for a folder in step with a vault its `Report::held_back`.
5. Give `kernoid_client::files::create_link` a `NewLink`.

Each is described under *Changed*.

### Added

- **Rules for what people may do**, set for the installation, a tenant, and one team folder, account or space – each level
  only ever stricter than the one above ([Rules](https://kernoid.dev/administration/#rules), KPR 0027): public links
  (whether there are any, end, longest duration, password, saving, adding), files that can carry programs (HTML, SVG), the
  largest upload and blocked file types, ways to log in and second factor, the longest login and logout when idle,
  passwords, app passwords, and mail scripts that pass mail on outside. In the administration, REST, GraphQL and
  `kernoid policies`; they hold on every way in, and for links that are already there.
- **Security in the administration:** what could be stronger, who has which role, and every public link of the tenant, to
  remove them. Before a rule about links is saved, it says how many links it touches.
- **Links only to look at** (`mayDownload` of `FileLink/set`): what a browser shows is shown, the rest is not sent.
- **Rules of programs:** a program declares its own, and asks for those in force, in the process
  (`embedded::Program::policies`, `Embedded::policies`) or over HTTP (`/v1/policies/…`, project role `policies`).
  `kernoid_core::policy` and `kernoid_core::media` (feature `policy`) are the calculation and the list of files a browser may show.
- **Leaked passwords** are refused where `login.leaked_passwords` names a file of their hashes; nobody else is asked.
- The SDKs for TypeScript and Flutter name the rule that refused something (`Problem.policy`).
- The days a tenant gives for setting up a second factor can be changed in the administration.
- **Backups on NixOS** (`services.kernoid.backup`), for a server with its database and the objects in a folder on the
  same machine: both every night, encrypted to another machine with restic, the main key to a place of its own, and
  `kernoid-restore` for the way back ([how to](https://kernoid.dev/nixos/#backup-and-the-way-back)).
- **kernoid as a virtual machine of uflosc**, for logins, calendars and files: `lib.machine` of the flake makes the
  image and the system for updates ([how to](https://kernoid.dev/nixos/#on-uflosc)). Mail is off in it for now.
- **`kernoid_db::start_sqlite`** (feature `start`) is now the one place where SQLite starts; `kernoid_spaces::store::start_sqlite` calls it.
  `kernoid-spaces` and `kernoid-jobs` with `sqlite` therefore depend on `kernoid-db`.
- **Apple's privacy manifest for the apps' Rust library** (`kernoid_bridge`): an iOS app adds a build phase that puts it into the
  library's framework (`kit/flutter/kernoid_bridge/README.md`). It gives the reason for reading files' metadata.
- **HTML of others as HTML to show** (`kernoid_markup::html::to_safe_html`): written anew with its text, structure, styles and links,
  and nothing that loads or connects by itself.
- **Spaces: asking before somebody is let in.** `Streams::invite_as` makes an invitation that lets nobody in by itself
  (`Inviting::asks`). `StreamsReport::asking` names who asks, and `Streams::let_in` chooses. Both sides read the same number
  (`Asking::request`, `Streams::asked_with`), which tells the right device from another that has the invitation. Invitations stay
  as they are unless a program asks for this, and guests and relays need no update. **Going back:** 0.13.3 and earlier on the same device let
  nobody in with such an invitation.
- **Spaces: an invitation may be good for less than a day** (`Inviting::lasts`), and can be taken back (`Streams::withdraw`).

### Changed

- **Breaking: `kernoid_client::files::create_link`** takes a `NewLink`; `FileLink` says more (`may_download`, `open`, `closed_by`, `ends`).
- New passwords that are the person's name or address, a short piece repeated or a plain sequence are refused.
- **Breaking: `Streams::log`** (`kernoid-spaces`) gives a `StreamLog`: `shown`, and apart from it `held_back`, the events dated too far
  ahead. Where a program took the log, it now takes `log(…)?.shown`, or `log(…)?.all()` if it has to have everything – and
  decides what to say of the rest. A program that writes events itself (`write_events`) takes `seq` and `prev` from the new
  `Streams::chain_head`, which counts both, and sets its clock by `shown` alone.
- **Breaking: `StreamsReport` and `SyncError`** are open to additions (`non_exhaustive`). New are `StreamsReport::ahead`, which names what is
  held back by stream, author and time, and `SyncError::ClockExhausted`: without a relay, nothing can come after an event with
  the last time there is. `Streams::ahead` looks through a whole space.
- **Breaking: `collections::Contents`** has `held_back`, how many changes are not shown yet, and the folder sync's `Report` has
  `held_back`, the files it left alone for that. `vault::held_back` says what is held back in a vault.
- **Events dated more than 24 hours ahead are held back** in a space at a relay (`kernoid-spaces`, KPR 0012, 12) until their time has
  come, also those a device has already, and its clock no longer goes along with them. What becomes due counts as `received`.
  What a device with a wrong clock wrote, or one that had gone along with a false time, is kept and shows later; what it
  writes from now on shows at once. Without a relay everything is shown as before.
- **A folder kept in step with a vault** (`kernoid-client`) leaves files alone that only look deleted or changed back because the
  vault holds something back.
- **Links in mail lead to a page that says where they go** (web app, both views), as the apps ask before they open one. Video
  meetings and links attached to events and tasks are opened by a button.
- **The original view of an email** is written anew by the server from the elements and styles it knows. Drawings (SVG) in mail
  are no longer shown, and embedded images count towards the limit each time they are shown.
- **Downloads are shown in place** (`inline=1`) only if they are of the usual types of images, sound and video, PDF or plain text;
  anything else is saved.
- **The `Content-Type` of a download** is written anew, over JMAP, links and WebDAV: one type, for text with its charset and without
  other parameters. What is not one type is sent as `application/octet-stream`.
- **A device that waits to join a space only learns whether it was let in**: a relay hands it the roster once it is, and an
  empty list until then. Invitations work as before, with earlier versions too. A device of an earlier version that waits
  while its relay is updated may say until it is let in that the relay is behind; it then comes in by itself.
- **Spaces: a device that was let in while the connection broke off** is named in `StreamsReport::added` by the next
  synchronisation.
- **Apps for iOS: SQLite is built without `statfs` and `fstatfs`**, for which Apple wants a reason and has none that fits. The build hook
  does it (`buildRustLibrary`); an app that did so itself can drop its own flags.

### Fixed

- **A queue on a device beside encrypted stores** (`kernoid-jobs`): `SqliteStore::open` and `in_memory` start SQLite the same way as
  stores do. As the first database of a process they could still make an encrypted store that another thread opened at that
  moment fail with "PRAGMA key requires a key of one or more characters". For `SqliteStore::new` the program opens the
  connection, and calls `kernoid_jobs::sqlite::start_sqlite` before.
- **A relay for tests beside encrypted stores** (`kernoid_relay::testing::start`): `kernoid_db::sqlite::SqliteDb::open` and `in_memory`,
  which it uses, start SQLite the same way. A test no longer has to call `start_sqlite` before. The feature `sqlite` of
  `kernoid-db` therefore takes `rusqlite`, too; both use the same SQLite, as before.
- **JMAP: push streams outlast an error of the database.** The event stream and the WebSocket stay open and look again after a
  second, then ever more rarely, up to once a minute; what moved meanwhile is told then. They were closed before.
- **A device that waits to join a space may ask again when 20 requests wait**: after a break its relay refused it with 429,
  although it had its place.

### Security

- **A relay takes a request to join a space only with the signature of the device that asks**, and only that device replaces it. Every
  relay should be updated: a kernoid server, `kernoid-relay` by itself and programs that serve one. Apps need nothing for it: they
  sign these requests already.
  **Look at spaces there are as well:** a device that was let in but never got to read – its app says "no key 0 for this device" or
  "the roster gives this person a key this device did not make" – has to be removed from the space by another device, and invited
  again; a person who came in with it is removed as a person. The update alone does not make up for it. What is written
  after the removal has new keys (`Streams::remove_device` or `remove_person`, then `renew` for a stream nothing is written to soon). The
  device itself forgets the space before it joins again (`Streams::forget`).

## [0.13.3] – 2026-12-31

Upgrading needs nothing but `kernoid migrate`, as always, and the new version. The keys of the certificates there are stay.

### Added

- **A new TLS key in two steps:** `kernoid acme next-key <DOMAIN>` makes the key that is to follow and shows the TLSA records of both;
  `kernoid acme use-next-key <DOMAIN>` has a certificate with it ordered, and refuses while DNS publishes TLSA records without
  it (`--force` does not look). `kernoid acme status` says where a next key waits
  ([how to](https://kernoid.dev/operations/#certificates-from-an-acme-ca)).
- **TLSA in the check of a tenant's DNS** (`kernoid tenant mail-dns`, `/v1/tenant/mail-dns`, the administration's *Domains*): the
  record `3 1 1` for the certificate kernoid's mail server shows, and `different` where the published ones do not accept it
  ([DANE for incoming mail](https://kernoid.dev/mail/#dane-for-incoming-mail)). It is optional; that it is missing is no fault.
- **`kernoid_spaces::store::start_sqlite`** starts SQLite once in the process. Stores do it by themselves; a program that opens
  SQLite connections of its own beside encrypted stores calls it before them.

### Changed

- **Renewing a certificate from an ACME CA keeps its key.** Up to 0.13.2 every renewal made a new one, so a TLSA record stopped
  matching with each of them, and servers that check DANE no longer delivered.
- Reading base16, base32 and base64 (`kernoid-codec`) looks characters up in a table instead of searching the alphabet:
  base64 about 17 times as fast (measured on Apple silicon). What is accepted and refused is the same.
- The documentation of `kernoid_runtime::serve::shutdown_signal` says what 0.13.0 did not: since then the call itself, not only
  awaiting it, needs a running Tokio runtime, and panics without one. It behaves as in 0.13.2.

### Fixed

- **Encrypted stores opened at the same moment** (`kernoid-spaces` with `sqlcipher`): when several threads opened the first databases of
  a process together, some could fail with "PRAGMA key requires a key of one or more characters". SQLite says that it is ready
  before SQLCipher is; stores now wait for both. Opening failed with an error; a store that opened was not affected.

## [0.13.2] – 2026-12-30

Upgrading from 0.13.0 needs nothing but the new version. There is no kernoid 0.13.1: only `@kernoid/pdf` came out under
that number, on npm.

### Added

- **PDFs in the web app without a viewer of the browser's:** where there is none, as on many phones, the app draws the pages itself.
  PDFs in vaults are shown, too, instead of only downloaded: what was decrypted stays on the page.
- **`@kernoid/pdf`** (`kit/pdf/web`), PDFs as pictures for web apps: drawn by hayro in a worker, within limits of time and memory. Its
  WebAssembly is there with and without vectors (`simd128`), and the browser gets the one it can run.

### Changed

- What draws PDFs in the apps is a crate of the kit, `kernoid-pdf` (`kit/pdf`), and the changed hayro is in `kit/hayro`; both were in
  `kernoid_bridge`. For apps nothing changes.

## [0.13.0] – 2026-12-30

**Upgrading:** where people log in with SAML at an identity provider, stop the processes of 0.12 before `kernoid migrate`. The
migration renames the table with kernoid's SAML keys, and until they are replaced those processes can neither answer such a
login nor show or change the keys. Everything else goes on while it runs. Back to 0.12 means the backup made before
([Operations](https://kernoid.dev/operations/#upgrading)).

An identity provider that sends kernoid unsigned LogoutResponses, and a directory that relies on what the SCIM service used to
overlook, need a change: see *Changed*.

### Added

- **SAML 2.0 identity provider** (KPR 0023, 7): services that speak SAML log people in with kernoid, as applications of the kind
  `saml` and under the same rules as those of OpenID Connect. Every tenant is an identity provider of its own (`/saml/<tenant>`).
  AuthnRequests by HTTP-Redirect and HTTP-POST, signed Responses and assertions, encryption, logins that begin at kernoid, NameID
  formats, attributes of one's choice, single logout, key change with overlap; REST (`/v1/saml-idp…`), GraphQL, CLI
  (`kernoid app add-saml`, `show-saml`, `set-saml`, `kernoid saml-key … --tenant`) and the administration's pages
  ([how to](https://kernoid.dev/federation/#services-that-speak-saml)).
- **SAML single logout without a browser** (KPR 0023, 7 and 8): a session an administrator ends, or that ends with the account or the
  password, ends at identity providers and services with a `slo_soap_url`, too.
- **SAML, HTTP-POST for kernoid's own messages** to identity providers: `sso_binding`, `slo_binding`.
- `scripts/saml-check.sh` tries kernoid's SAML in both roles against pysaml2.
- **SCIM server, complete** (KPR 0023, 10): filters with every operator, `and`, `or`, `not`, parentheses and value paths on every
  attribute that is returned; PATCH with every path of RFC 7644; `attributes` and `excludedAttributes`; `POST /.search`;
  `GET /scim/v2` over users and groups; `If-None-Match`; sorting by every returned attribute; `/ResourceTypes/{id}` and
  `/Schemas/{id}`, with the schemas in full; `/Me` is answered `501`.
- **Connected services** (KPR 0023, 9): kernoid keeps a tenant's people and groups in services outside over SCIM 2.0 –
  everyone, or the accounts and groups named for a service. It logs in with a bearer token, a password or OAuth client
  credentials, says what it would do before it is switched on, sends only what differs, looks daily for what others
  changed, and holds back when many accounts would be removed at once. In the app's administration, under
  `/v1/scim-targets`, in GraphQL (`scimTargets`) and as `kernoid scim-target`; needs `provisioning.manage`. Tried against
  kernoid's own SCIM service and scim2-server 0.11.0; not with a commercial service yet (OPEN).
- A kind of notice, `scim_target.stopped`: a connected service is held or cannot be reached.

### Changed

- **SAML:** a LogoutResponse of an identity provider must be signed; an unsigned one no longer ends the logout with success.
- `kernoid-passport`: `Kind` has `Saml`; `NewApplication`, `ApplicationInfo` and `ApplicationUpdate` have `saml`; `SamlSettings` has
  `sso_binding`, `slo_binding` and `slo_soap_url`; `Oidc::saml_slo` and `saml_slo_message` answer with a `Step` – an address or a form.
- **SCIM:** `userName eq "…"` finds the login name alone; an alias is found with `emails.value eq "…"`. A PATCH path that is no
  attribute is refused (`invalidPath`) instead of being left out, as are filters on what is not returned, and a body whose
  `schemas` do not name the resource's. An unknown member of a group is `400 invalidValue`, no longer `404`.
- `kernoid-accounts`: `ScimFilter` is `ScimLookup`; `scim_users` and `scim_groups` take no filter, and `scim_user_ids`,
  `scim_group_ids`, `scim_users_of` and `scim_groups_of` are new.

### Fixed

- `kernoid-relay` told to stop in the moment it said that it is listening ended at once instead of in order.
  `kernoid_runtime::serve::shutdown_signal` listens from the call on, not only once it is awaited. So the call itself needs a
  running Tokio runtime: a program that calls it before it has built one panics at its start.

## [0.12.0] – 2026-12-27

**Upgrading a program that builds on the crates:** `kernoid_web::LOGIN_UI` and `WEB_APP` are folders (`kernoid_embed::Folder`:
`get`, `iter`) instead of tables of paths and contents; `kernoid_web::Files` is gone. `Oidc::finish` of kernoid-passport takes
an `Answer` in place of `consent`, `Oidc::idp_callback` a `Callback`, `Oidc::device_authorization` the device's user agent. `Identity::change_own_password` of
kernoid-accounts takes what is kept (`account::Keep`),
`Identity::active_service` when the token was issued. `Identity::add_openpgp_key`, `retire_openpgp_key`, `set_openpgp_key_copy`,
`remove_openpgp_key_copy` and `set_mail_e2e` take the login (`LoggedIn`), `IdentityError` has `SessionRequired`, and the events
`AccountEvent::OpenPgpKeyAdded`, `OpenPgpKeyRetired` and `MailE2eSet` have `login`. `AccountEvent::PasswordChanged` says what
was kept (`Option<Keep>`), and `AccountEvent::AppLoginsEnded` is new: a `match` over all events needs both.

**Before the update: back up, and stop all processes of the old version** before the new one starts. 0.11 starts with the new
schema, but once 0.12 has ended an account's app logins – as the command below does – or kept them with a new password, 0.11 answers `503` to
every change of that account; and an account that 0.11 deactivates after the migration keeps its tokens. The way back to 0.11 is the
backup. While `kernoid migrate` runs, logins of apps may wait: a fraction of a second as a rule, 12 seconds in a test with half a
million refresh tokens on a busy computer.

**Required after the update: end the logins of apps on people's devices.** The update ends no login except those of
accounts that are deactivated: whoever took one before keeps it (see Security). Once **all** processes of the old version
have stopped – as long as one runs, such logins can still be made –, run for every instance

```sh
kernoid app end-logins <INSTANCE> --on-device
```

It ends the logins of kernoid's own apps and of every registered application that is answered on the device (a private
scheme, `localhost`, a loopback address); people log in again there. `--dry-run` only counts. App
passwords are not affected. Access tokens in the JWT
format stay good for up to an hour with programs that check them by their signature alone. Accounts that were deactivated and
activated again before the update got their logins back: `kernoid account end-app-login <ACCOUNT> all` where that was
meant to lock somebody out. What somebody with such a login can have left behind, and where to look for it, is in
[Operations](https://kernoid.dev/operations/#after-updating-from-011-end-the-logins-of-apps).

**Upgrading an instance with a login UI of its own:** for logins whose answer goes to a program on the person's device it
has to ask for the confirmation described under Security and send `confirmed`; until it does, these logins – kernoid's own
apps' included – are refused. Web sites with `https` redirect URIs, device logins and logins that stand are not
affected.

**Not tried yet (OPEN):** the PDF view on real iPhones, iPads and Android devices, on Windows and on Linux with x86-64 –
it was on macOS, in the iOS simulator and on Linux with ARM64.

### Security

- **Logins of apps on a device are confirmed by the person** (RFC 8252, 8.6). Where the answer to a login goes to a private
  scheme or to the device itself – `localhost`, a loopback address, with `https`, too –, kernoid cannot tell which program on the device asked for it; a session in the browser was
  enough to finish such a login without asking – for kernoid's own apps, and for other applications whose consent was given
  earlier or not needed. Now the server finishes it only after the person confirmed this one login, on a page that names
  the application and what it gets access to, or logged in for it there; `prompt=none` gets `interaction_required`. In the API: `confirmation` in an auth
  request, `confirmed` when finishing it, the problem type `confirmation-required`. Web applications on `http://localhost`
  ask, too. Logins with `https` redirect URIs of web sites, renewals and device logins stay as they were. All earlier versions are
  affected – kernoid's own apps since 0.2.0 –: update.
- **A new password ends the logins of apps**, too – kernoid's own and registered applications' –, where only the account's
  sessions ended before; so does resetting its second factors. Who changes their own password can keep them
  (`keep_app_logins`), which `account.password_changed` in the audit log then says; after a forgotten password, or with one set by an administrator, all end.
- **A new password removes app passwords**, too, with which mail programs and other devices log in; before, they stayed.
  Who changes their own password sees them by name and can keep them (`keep_app_passwords`, in the audit log like the other); after a forgotten password, or
  with one set by an administrator, all go, and what is connected with them ends.
- **An app's login no longer replaces the OpenPGP key.** An app's token for the account's data or an app password could put a
  key of its own in place of the account's, or retire it; what others shared with the account after that was encrypted to the
  foreign key, also once the login was ended. Now that takes a login with the browser of the last 15 minutes, with the
  second factor where the account has one (in JMAP `loginRequired`, `mfaRequired`), and changing the protected copies of a key a session. So does switching encryption of mail on arrival on or off, which an app could, too:
  off, and mail was stored readable without the person noticing. An app can still
  make an account's first key. The audit log says what a key was added or retired and the encryption of mail switched with. How to find such a key and get back to one's own is in
  [Operations](https://kernoid.dev/operations/#an-openpgp-key-that-is-not-the-persons).
- **No password link goes to a mailbox the account reads itself.** A contact address may be the account's own address in
  kernoid. Where a tenant lets people ask for a new password by email (off by default), or an administrator sent a link,
  it then arrived in the very mailbox that apps with access to the mail read: such an app could set the password and, without a
  second factor, log in. Now no link goes to the account's own addresses and aliases, to groups it is in or to mailboxes shared with it
  ([Login](https://kernoid.dev/login/#no-link-to-oneself)). **After the update**, these accounts need a contact address elsewhere to
  set a forgotten password themselves.
- **Submission and POP3 end with the login they were opened with.** A connection that was open went on after a new password, a
  removed app password or an ended app login, for as long as it was kept open: it could send mail as the account, read
  the inbox and delete from it. So did one with an app's token after its account was deactivated and activated again.
  Now submission looks at each sender and recipient and before it takes a message, also one that began before
  (`530 5.7.0`; the client may log in again), and POP3 at every command, `QUIT` with its deletions included.
- `kernoid collections export` wrote control characters in names and texts to the terminal as they are. On a terminal they
  are now shown as numbers; a file or a pipe gets the data unchanged.
- An app password asked for in a session that ended at the same moment was made all the same. No longer.
- **A device fetching its tokens** at the very moment its login ended – with a new password, by an administrator or by
  deactivating the account – kept them. So did a service account and a wallet whose token was being issued while the
  account was deactivated, once it was active again.
- **Deactivating an account ends its logins of apps for good.** Their tokens were refused only while the account was
  inactive, and good again once it was reactivated. An account that is only restricted while a request on its data is open
  keeps them. The same goes for a service account's tokens and a wallet's for
  credentials to be issued.
- **What others write no longer passes for kernoid's own words.** A scope could be any text, and one kernoid does not know
  stood in the sentence that asks the person to confirm a login, on the account page and in the terminal. Scopes have the
  characters of RFC 6749, 3.3, or the request is refused (`invalid_scope`); kernoid's own apps get only scopes kernoid
  knows; unknown ones are shown apart, shortened, three at most. A new name of an application has no invisible characters
  and none that turn the direction of writing; names stored earlier are shown without them. The login page showed any text in
  the address `/login/idp#error=…` as the reason a login failed; now only kernoid's own reasons. The name a wallet gives itself is
  shortened and shown in plain characters.
- **The commands print control, invisible and direction-turning characters as numbers** (`\u{1b}`; in JSON as `\u001b`): a device's
  name for itself, a calendar's or another server's answer could write over other lines of the terminal.
- A token renewed at the moment its login or consent was withdrawn could outlive that. No longer.
- **Logins at an identity provider: the answer has to come from the provider asked** (RFC 9207, 2.4). `/idp/callback` did
  not look at the issuer an OpenID provider names in its answer. Now it has to be the provider's, and has to be there if
  the provider announces it, before the answer is taken for the provider's; only an error may leave it out, as Google's
  do. An answer with a parameter twice is refused. Providers that neither announce nor send it log in as before.
  **Keycloak** (since 23) announces it always: a client there with *Exclude Issuer From Authentication Response* switched on
  has to have it switched off, or logins are refused with a message that says so
  ([Federation](https://kernoid.dev/federation/)).

### Added

- **The licences of what others made** can be read in the apps: `LicensesPage` in `kernoid_shell`, reached from the account page
  and the settings (`LicensesSection`). Beside those of the Dart packages, which Flutter collects, the apps now bring those of
  everything in the Rust library – its crates, hayro's fonts and colour profiles, Rust's standard library – and of IBM Plex and Lucide.
  Until now an app had them nowhere.
- **The same for the server, the relay, the operator, the terminal app, the web app and the login pages**: `kernoid licenses`,
  `kernoid-relay licenses`, `kernoid-operator licenses` and `kernoid-tui --licenses` print the texts; the images have them in
  `/usr/share/doc`, the crates and the Nix packages beside the program; the web app's menu, the pages of shared links and the login pages
  lead to them on one's own server (`/app/licenses.txt`, `/login/licenses.txt`). `scripts/licenses.py` collects them all, for each
  program what `licenses.toml` says it is built of, and CI checks that they are current.
- **The web app replaces the OpenPGP key** (account page, *End-to-end encryption*): it says before what can no longer be
  read, shows the new recovery code in a dialog of its own, and changes nothing before the person has kept it. The new code opens the
  earlier key, too, if that was unlocked; if not, it keeps its old code. The code or a passkey of an earlier key opens
  it, and the app says so if the key in use is another.
- `kernoid app end-logins --on-device` ends the logins of all applications that are answered on the person's device.
- **Logins of apps**: the account page lists the logins of applications that keep their tokens – with the device, when they
  were made and last used, and what they reach –, to end one or all; administrators have the same for an account. In the
  API `/v1/account/app-logins` and `/v1/accounts/{id}/app-logins`, in GraphQL `myAppLogins` and `accountAppLogins`, in
  `@kernoid/sdk` `appLogins`, `endAppLogin` and `endAppLogins`, on the command line `kernoid account app-logins` and
  `end-app-login`; `kernoid app end-logins` ends those of an application in an instance or a tenant. The audit log has
  `account.app_logins_ended`.
- **Administrators see an account's app passwords** – name, when made and last used, never the password – and remove one or
  all: `/v1/accounts/{id}/app-passwords`, in GraphQL `accountAppPasswords`, `removeAccountAppPassword` and
  `removeAccountAppPasswords`. The account page says what a new password does not end.
- **`kernoid-embed`** (kit, MIT): a folder – a built web app – in the program, in place of `rust-embed`: the build script
  names it (`kernoid_embed::build::folder`), `kernoid_embed::folder!` has its files, and with the feature `axum` `Web`
  answers requests: media types, `ETag` and `304`, assets kept for a year, `index.html` for the app's own paths, 404 for an
  asset of another version, a page changed on its way out (a nonce, a base path), and a page that says so when the web app
  was not built.
- **`@kernoid/sdk/openapi`**: the web app's typed client of an OpenAPI description, now for every program, in place of
  `openapi-fetch` with the same calls: `createClient<paths>()`, parameters, bodies, answers and failures typed after
  openapi-typescript, headers for every request, middleware.
- **The brand of a program that builds kernoid in** (`embedded::Program::brand`): its name, logo (light and dark), icon and accent
  colour in place of kernoid's on the login UI, the account page and the rest of the web app, links to files, and in mail.
  Logos come from the program's own origin and run no script, the accent has to be readable; without a brand, nothing changes.
- A program that builds kernoid in may have **`/`** itself: a route of its own for it goes before kernoid's redirect to `/app/`.
- **kernoid-codec:** `deflate` writes blocks with Huffman codes of their own and looks ahead for longer matches: what it
  compresses – ZIP exports, SAML requests, status lists – is as small as zlib's level 6 makes it. Inflating is many times
  faster, and `deflate::Inflater` inflates a stream of any size as it is read. New: `deflate::zlib` (RFC 1950) and
  `deflate::gzip` (RFC 1952), each with `deflate` and `inflate_at_most`, and `checksum` (CRC-32, Adler-32).
- **kernoid-runtime:** the feature `system` – the user's folders (`system::{home_dir, data_dir, config_dir, cache_dir}`,
  the same as the crate `dirs` gives) and `system::host_name` – and the feature `net` with `net::IpNet`, a network such as
  `10.0.0.0/8` or `fd00::/8`.
- **kernoid-runtime:** the feature `terminal` with `terminal::read_hidden`, which asks for a password on the terminal
  without showing it, on Unix. What was typed is overwritten in memory; the password comes as `Zeroizing<String>`.
- **kernoid-runtime:** the feature `block-on` with `block_on`, which waits for a future on a thread without an async
  runtime.
- **kernoid-runtime,** `cli`: options whose value may be left out (`Option<Option<T>>`), a subcommand that may be
  (`Option<Command>`), and in `#[arg(…)]` `overrides`, `required_unless`, `equals`, `negative` (numbers), `trailing`
  (the command line of another program), `value_name` and `hide`. `#[command(name = …, alias = …, hide)]` on a variant
  names a subcommand. `global` works in every command, for those below it; `range` limits whole numbers. A program
  whose usage errors do not exit with 2 takes `cli::try_parse` and `Stop::with_usage_code`. `#[cfg(…)]` may stand on
  fields and variants, `choices!` makes an enum of the words an argument may be, and `cli::differences_with` tests a
  program that reads its arguments in its own way. `#[arg(command, alone)]` keeps a subcommand and the command's own
  arguments apart. `Stop::why` says whether help was asked for, a subcommand is missing or the arguments are wrong;
  `Command::{subcommand, usage, wrong}` give a program the usage of a command and an error like the others for its own
  checks.
- **kernoid-crypt:** `keystore::has` says whether the system's key store keeps a secret, without reading it and without
  asking the person to unlock anything; the same on `keystore::secret_service::Secrets`.
  A Secret Service without a collection to keep a secret in is `keystore::Error::Unreachable`, like no key store at all,
  so that a program can keep its key elsewhere; it was `Error::Other`.
- **kernoid-runtime:** `error::Error::downcast_ref` finds an error of a type under its context, and
  `ensure!` does without a message.
  `logging::Logger::install` makes any logger the process's – one that writes to standard error, or `without_time`.
- **kernoid-http:** the feature `blocking` with `blocking::Client` for programs without an async runtime; its answers are
  read piece by piece or as a `std::io::Read`. New on both clients: `patch`, `delete` and
  `text_lossy`.
- **`kernoid-dbus`** (kit, MIT): the D-Bus client of kernoid's key store as a crate of its own, in place of `zbus` and the
  like: the session bus, calls, signals, and objects that others call; blocking, without unsafe code. New in it: every type
  but file descriptors, and answers to `Properties`, `Introspectable` and `Peer`.
- **`kernoid-desktop`** (kit, MIT), notifications: `Notification` through `org.freedesktop.Notifications` on Linux,
  UserNotifications on macOS (programs in an app bundle) and the notification area of Windows, in place of `notify-rust`.
- **`kernoid-desktop`**, the menu bar: `Tray`, an icon with a menu – entries, notes, separators, submenus, check marks –
  that changes while the program runs, and `run`, the event loop macOS wants for it, in place of `tao`, `tray-icon` and
  `ksni`. On Linux a StatusNotifierItem with dbusmenu, without GTK. The icon is plain RGBA.
- **`package:kernoid_sdk/browser_login.dart`** (Flutter SDK): the browser's part of a login alone, for apps whose login
  protocol runs elsewhere – the system's login window, or a port of this machine on Linux and Windows. It takes only the
  answer to its own login – the same address, the same `state` – and ends after ten minutes.
- **`Tx::lock_shared`** of `kernoid-db`: many transactions hold an object together, and who changes it waits for all of them
  (`FOR SHARE` in PostgreSQL). `Op::Get` has `lock: Option<Lock>` in place of `bool`, for adapters written elsewhere.

### Changed

- **PDFs in the apps are drawn in Rust** (`kernoid_files`, `kernoid_bridge`), with
  [hayro](https://github.com/LaurenzV/hayro), no longer with PDFium: an app needs no `pdfium_flutter`, `pdfrx_engine` and
  `pdfium_dart` any more, nor their entries in `dependency_overrides`, and downloads no library when it is built.
  `PdfView` is used as before. New: form fields and annotations without an appearance of their own are drawn; text whose Chinese,
  Japanese or Korean font the file does not bring is drawn with the system's; layers follow expressions and what they are
  for. Text whose font is not there, damaged pictures and other parts that cannot be read or would cost too much are left out, and a
  note above the pages says so; a file with a password is named as such. A page that would take too much memory or time is stopped, without
  the app – time in which the device stopped the app does not count – and one that took too long can be tried again; if one cannot be stopped, no other PDF is opened until it ends or the app is started anew, and the person is told.
  Pictures differ from PDFium's in edges and shades; a cut-off JBIG2 picture is missing, with a note, where
  PDFium showed its beginning. Four of hayro's crates are in the bridge with changes of ours
  (`kit/flutter/kernoid_bridge/hayro/README.md`). The bridge has an allocator of its own for this: a program's crate
  that builds on it cannot set another.
- **`@kernoid/sdk`:** a login's callback has to name its issuer if the server announces that it does (RFC 9207), as kernoid
  does, and may have no parameter twice (RFC 6749).
- **kernoid-auth:** the same, also for a callback that says the login failed. A callback that named another provider was
  taken before; the ID token was checked and is still. `RelyingParty::finish` takes a `relying::Callback`
  (`Callback::parse` reads it from the URL's query) in place of the code and the state; the routes of `web` need no change.
- `kernoid_crypt::keystore::dbus` is gone: the client is `kernoid-dbus`, the Secret Service
  `kernoid_crypt::keystore::secret_service`, on Linux alone. The key store itself is as it was: the same items.
- The functions of `kernoid_crypt::keystore` fail with `keystore::Error` in place of a text: `Unreachable` (there is no key
  store), `Refused` (it stayed locked, or it or the person refused) or `Other`, each with a text for the
  person.
- On Linux, a Secret Service without a default collection keeps secrets in its first one that lasts longer than the login;
  it was an error.
- **kernoid-http** reads the system's trust store at the first HTTPS connection, no longer when a client is built. A
  system without root certificates gets a client, for plain HTTP; its HTTPS requests fail (`Kind::Tls`). `tls::trust` may
  be called until then.
- **kernoid-runtime:** `cli::Stop` has the field `why`.
- **The app kit builds its Rust library with a build hook of Dart's** (`hook/build.dart`, `kernoid_bridge/build.dart`) in
  place of cargokit and its platform folders, and is a dynamic library on every system. A program's app with a plugin
  like `kernoid_native`: put the one-line hook in its place (`docs/app-kit.md`) and take the platform folders out; an
  app's debug build has the optimised library, too. The hook builds for the processors kernoid's apps are made for and
  stops at others: an iOS app leaves other simulators out (`EXCLUDED_ARCHS`, `docs/app-kit.md`).
- **An app on the kit needs neither CocoaPods nor WebKitGTK:** every plugin of the kit is a Swift package, so that the
  Podfiles can go, and on Linux `libgtk-3-dev` is enough to build (no `libwebkit2gtk-4.1-dev`).
- **kernoid-http:** `localhost` and every name below it are this machine (RFC 6761), without asking the system's resolver.
  `kernoid-client` had that for its own server alone. An entry of the hosts file or of a container network that gives such
  a name to another machine no longer counts; `ClientBuilder::resolve` still does.
- **HTML mails in the apps are drawn by the kit itself** (`kernoid_mail`), in place of `flutter_widget_from_html_core`:
  tables with columns as wide as they ask for, the mail's own background, text that can be read in the dark, quotations
  with a line beside them. As before nothing is loaded before the person says so, nothing of a mail runs, and a link
  shows where it leads before it opens. The allowance to load pictures now ends with the mail it was given for.
- **Dropping files into the apps** is the kit's own (`KFileDrop` in `kernoid_shell`), in place of `desktop_drop`, on macOS,
  Windows and Linux; files are no longer taken while a dialog or another page lies on top. Dropping onto the Android app,
  which `desktop_drop` also had, is gone.
- **The icon in the menu bar of the apps** is `kernoid-desktop` over the bridge (`TrayIcon`), and hiding the window behind
  it the kit's own (`AppWindow` in `kernoid_shell`), in place of `tray_manager` and `window_manager`. An app on the kit no
  longer needs `libayatana-appindicator` on Linux, nor `assets/tray/tray.ico`: `assets/tray/tray.png` is the picture on
  every system. On a Linux desktop without a place for icons, closing the window now minimises it instead of hiding it
  where nothing could show it again; icons of the older kind (XEmbed) are no longer used there.
- The login UI and the web app built into kernoid name the encoding of their texts (`text/html; charset=utf-8`), and are
  sent with an `ETag`; a browser that has the page already gets `304`.
- A build of kernoid without the login UI or the web app shows a warning of Cargo.
- `release.yml` logs in to crates.io once more, between the crates `kernoid-server` builds on and the server: one token no
  longer has to last for both.
- **Networks in the settings** (`http.trusted_proxies`, `mail.trusted_proxies`) are read by kernoid's own `net::IpNet`, no
  longer by the crate `ipnet`. They mean the same, with two differences: an IPv4 address with a leading zero
  (`010.0.0.0/8`) is refused, and a network of IPv4 written in IPv6 (`::ffff:10.0.0.0/104`) holds its IPv4 addresses.
  `kernoid_mail::proxy::IpNet`, `serve::Listener` and `serve::Connections` have the new type; `contains` takes the
  address itself.
- **The apps log in through the SDK's login window** (`BrowserLogin`) in place of `flutter_web_auth_2`. An app on the kit
  names `kernoid_sdk` in its `dependency_overrides`, too, and takes `com.linusu.flutter_web_auth_2.CallbackActivity` out
  of its Android manifest; one whose application id is not `dev.kernoid.kernoid` declares
  `dev.kernoid.sdk.CallbackActivity` there with the scheme `dev.kernoid.kernoid`.
- **Pictures of a mail are loaded over https only**, from public addresses, and after at most five redirects; an address
  with http is asked for over https. Pictures beyond 32 megapixels or 20 MB, and more than a mail may hold together, are
  not shown, and a very long mail is cut with a note that says so.
- **A mail loads five pictures at a time**, 300 and 50 MB in all, and none once it is closed.
- **An HTML mail stands in a frame** in the apps, so that nothing it draws looks like a part of the app.
- **The question before a link of a mail opens** puts the host it leads to first, and says when the address has a user
  name before the host or letters of another script.
- **A login's callback has to name its issuer** if the server announces that it does (RFC 9207), as kernoid does, and may
  have no parameter twice – in `kernoid-client` and in the Flutter SDK.
- `KFileDrop.onDrop` may return a future: files another program made for the drop are there until it ends.

### Fixed

- The bridge (`kernoid_bridge/build.dart`) builds on macOS also where cargo is there without rustup: C code in it found no
  header (`stdlib.h`), as Xcode's first `cc` knows no SDK.
- **kernoid-spaces**, and vaults in the apps: a relay at a name below `localhost` is reached on systems whose resolver does
  not know such names.
- Web app: an email being written is no longer lost without a question when a link or the browser's Back leads to another page
  of the app. The question was there, but came after the page was gone.
- The web app shows recovery codes – of the OpenPGP key and those for logging in – in a dialog that asks before it closes, and
  the login page asks before it is left; new codes for logging in are made only after a question, as the earlier ones stop working.
- Web app, OpenPGP key: a key set in from a file gets its new recovery code only once that is kept; an answer that was lost no longer
  leaves a key nobody can open; whatever became of a change, the app says to keep the new code and any older one;
  the new code opens the earlier keys that are unlocked, too; a page left open does not replace a key made elsewhere since. Encryption of mail as it arrives is
  switched on only with the key unlocked. A passkey that is removed is taken from every key, after a warning if nothing else opens one
  of them. A passkey added to a second key no longer fails to unlock it.
- The web app asks before a passkey is removed from the account, says which keys for end-to-end encryption only the recovery code opens
  then, and takes the passkey's copies from them.
- A group's address as somebody's confirmed contact address, or at registration, was answered with an internal error; it is refused as taken.
- The terminal app and `kernoid` show what is typed again after a password was broken off with Ctrl+C. `kernoid` asks for
  it on the terminal itself (`/dev/tty`), also when standard error leads elsewhere. Where standard input is a terminal but
  `/dev/tty` cannot be opened, it used to read from standard input; now it says that there is no terminal to ask on, and
  that the secret can come through a pipe. A program that another one ends (SIGTERM, SIGHUP) while it asks still leaves
  the echo off.
- **kernoid-relay:** `node::InProcess` panicked on a thread that belonged to no tokio runtime (`there is no reactor
  running`). It works on every thread but a runtime's own workers now, as documented.
- Apps: styles, addresses and file names of a mail that are made to be slow to read no longer hold the app up, and nothing
  of a mail is drawn outside its own area.
- Apps: a long text without breaks no longer holds the app up, and a link to a site whose name has signs in it that no
  name can have – or that are not seen – is not opened.
- Apps: what stands above a mail about its pictures, or its size, can be read in full in a narrow window.
- Apps on Android: a callback that is not the waiting login's own no longer ends it, and the login opens in a browser
  only, not in any app that says it has tabs. No error of a login shows its address.
- Apps: setting up Explorer or Android's Files app ends a login of another account, which the browser may give, before any
  vault is handed over. The File Provider did so already.
- Apps on macOS: files another program made for a drop are removed after use, or at the next start.
- Apps on Linux and Windows: the window comes to the front again after a login.
- Apps on macOS: closing the window while folders are kept in step hides the app, as meant, and no longer ends it.

## [0.11.0] – 2026-12-26

A device can have access to a space for a time, and the crates are named and cut as in every falkOSS project. Upgrading a
running kernoid takes no migration and no change of configuration.

**Before a program uses access for a time** (`Streams::invite_until`), update the relay and every device of that space:
earlier versions refuse a roster with such a device. A relay of 0.10.1 or earlier never lets the invited device in: it goes
on waiting, `StreamsReport::not_let_in` tells the device that invited it, and the space works on for the others. A device
of 0.10.1 or earlier reads nothing new of the space from then on (`the roster is not valid`), also after that device was
removed; once updated, it catches up with nothing lost. Spaces without such a device stay as they were.

**Upgrading a program that builds on the crates:**

| Up to 0.10.1 | From 0.11.0 |
|---|---|
| `kernoid-base` | `kernoid-core` (`kernoid_base::…` → `kernoid_core::…`), the feature `log` as before |
| `kernoid-base`, feature `cli`: `kernoid_base::{cli, commands!}` | `kernoid-runtime`, feature `cli`: `kernoid_runtime::{cli, commands!}` |
| `kernoid_config::error`, `bail!`, `ensure!`, `format_err!` | `kernoid-runtime`, feature `error`: the same names in `kernoid_runtime` |
| `kernoid_config::{read, text_of}` | `kernoid-runtime`, feature `read`: `kernoid_runtime::{read, text_of}` |
| `kernoid_config::Error` of these two | `kernoid_runtime::read::Error`; `kernoid_config::Error` is `Config`'s alone and holds it as `Error::Read` |
| `kernoid_config::Secret` | `kernoid-runtime`, feature `secret` (comes with `read`): `kernoid_runtime::Secret` |
| `kernoid_config::{Tls, ForwardedHeaders}` | `kernoid-runtime`, feature `read` or `serve`: `kernoid_runtime::{Tls, ForwardedHeaders}` |
| `kernoid_config::LogFormat` | `kernoid-runtime`, feature `read` or `logging`: `kernoid_runtime::LogFormat` |
| `kernoid-config`, feature `serve`: `kernoid_config::serve` | `kernoid-runtime`, feature `serve`: `kernoid_runtime::serve` |
| `kernoid-config`, feature `log`: `kernoid_config::log` | `kernoid-runtime`, feature `logging`: `kernoid_runtime::logging` |

### Added

- **Access to a space for a time** (KPR 0012, 6): `Streams::invite_until` (`kernoid-spaces`) invites a device whose access
  ends at a moment. The relay serves it nothing from then on (code `ended`, `RefusalCode::Ended`), without another device
  having to be there; `Streams::remove_ended` takes such devices out of the roster. Among peers nobody enforces an end.
- `StreamsReport::not_let_in` (`kernoid-spaces`) names the devices the relay refused to let in, as `NotLetIn` with the
  invitation and why; before, nobody was told. `ends_unknown` says that the relay most likely does not know access that
  ends and needs an update. A program that makes a `StreamsReport` with all its fields has to name it.
- `kernoid-runtime` (in the kit, MIT): what every program needs to run, each part a feature and none a default – `cli`, `error`,
  `read`, `secret`, `logging` and `serve`. It depends on no other crate of kernoid.
- `kernoid-relay` has the feature `testing`: `testing::start` and `testing::start_with_key` run a relay in memory for the
  tests of a program that keeps spaces. An address in `KERNOID_TEST_RELAY` is used by `start` instead.

### Changed

- `Device` (`kernoid-crypt`) has the new field `until`: programs that make one with all its fields have to name it.
- `kernoid-base` is now `kernoid-core`, without its feature `cli`.
- `kernoid-config` holds kernoid's own settings alone and has no features. What moved to `kernoid-runtime` is under MIT
  from now on, before under AGPL-3.0-or-later.
- `kernoid-runner` and `kernoid-operator` no longer take `kernoid-config`.
- `kernoid-tui` and `kernoid-operator` name open ranges of their dependencies instead of exact versions, so that others can
  build with them.
- Lines a program logs about `serve` have the target `kernoid_runtime::serve`, before `kernoid_config::serve`: a filter
  that names it (`log.filter`, `RUST_LOG`) has to be changed.

## [0.10.1] – 2026-12-26

For programs that build on the spaces. Nothing has to be done to upgrade: no migration, no change of configuration.

### Added

- `Streams::write_events` (`kernoid-spaces`) writes events a program made itself, in several streams and spaces, all or
  none – for what belongs together, such as both sides of a transfer. `StreamBackend::add_new_events` does it for a
  node's store; a backend that wraps another should hand it on.
- `Streams::came_with` (`kernoid-spaces`) names the invitation a device came in with, by `invitation_id` of its text – for
  a program that keeps something about an invitation.
- `Streams::sending_at_sync` (`kernoid-spaces`): what is written waits for the next synchronisation, so that writing never
  waits for the network.

## [0.10.0] – 2026-12-24

**A fresh start.** Installations of earlier versions are set up anew; an upgrade is not provided for, and `kernoid migrate`
begins with an empty database. This section says what kernoid 0.10.0 is and can do, not what changed since the version
before.

kernoid is one self-hostable system for an organisation's core – identity, mail, calendars, tasks, contacts and files –,
the end-to-end encrypted spaces beside it, and the crates and SDKs other programs build on. It is a pre-release: no
independent security review yet, and formats and interfaces may still change. How to begin: [Getting
started](https://kernoid.dev/getting-started/). What is not there yet: [Roadmap](https://kernoid.dev/roadmap/).

### Identity and login

- **One account** for mail, calendars, files and every program that logs in with it; each service is given on its own,
  by rule or by hand, so that there are accounts with calendars and no mailbox. Instances hold tenants, tenants hold
  domains, groups, roles and projects (KPR 0001, KPR 0003).
- **Login** with password, TOTP, passkeys and recovery codes; whoever has set up a second factor is asked for it, and
  tenant and application can require one. After a login at another provider it is asked for only where it is required
  and the provider did not say that it asked for one. Changing how one logs in always needs the account's own. Forgotten
  passwords by one-time link, where the tenant allows it; attempts are bounded, also side by side.
- **What is open ends with its login:** event streams, WebSockets, IMAP connections that idle and push subscriptions.
- **OpenID Connect provider** (KPR 0023): authorization code with PKCE, device flow, refresh tokens, introspection,
  front- and back-channel logout. Whoever wants a person's mail or data (`mail`, `urn:kernoid:data`,
  `urn:kernoid:data:tasks`) needs that person's consent, whatever the application's settings say;
  `urn:kernoid:data:tasks` gives the tasks and nothing else.
- **Other providers:** login with OpenID Connect and SAML 2.0, bound to the browser that started it; "Sign in with …";
  provisioning with SCIM 2.0; a read-only LDAP directory for older software.
- **Service accounts** for software, with project roles, or with roles of a tenant or instance and the scope
  `urn:kernoid:admin` for programs that administer.
- **Digital credentials** (KPR 0022): verifying, issuing and logging in with them, over OpenID4VP and OpenID4VCI.

### Mail

- **Receiving and sending** (KPR 0002): SMTP with SPF, DKIM, DMARC, ARC, MTA-STS and DANE, a basic spam filter, Sieve,
  submission, a queue whose workers share the work safely, and bounces. Where DNS gives no answer, a check has neither
  passed nor failed.
- **Reading:** JMAP with push, IMAP4rev2, POP3; full-text search, shared mailboxes, sending as a group, vacation
  responses, import and export. The PROXY protocol for load balancers in front of the mail ports.
- **End-to-end encryption** with OpenPGP (KPR 0006), in the web app, the app and the terminal app. The sender shown is
  the one the message was delivered from; another one named inside is a warning.

### Calendars, tasks and contacts

- **Calendars and address books** (KPR 0004) over CalDAV, CardDAV and JMAP: series with changes to single instances and
  to "this and all that follow", invitations by mail, private events, attachments and pictures, sharing.
- **Invitations are guarded:** only its organizer, or their secretary, can change a stored event by mail, and only an
  invitation that names the account enters its calendar by itself.
- **Tasks** over JMAP and CalDAV: lists, subtasks, dependencies, series, reminders, shared lists. In JMAP a task is no
  event.
- **Encrypted** calendars, task lists and address books; the same without any server, as collections of a space.

### Files

- **Stores** of accounts and team folders (drives) over JMAP and WebDAV (KPR 0005): sharing, versions, full-text search,
  public links to view or to add, each link bounded in passwords tried and files taken.
- **Large files** go up in upload sessions, in parts that can be sent again; whether there is room is said first.
- **The trash:** what is deleted goes there from every client, WebDAV included, and from a shared folder into its
  owner's; what a file replaces goes there, too. It counts against the quota until it is emptied.
- **Vaults** (KPR 0006, 10): end-to-end encrypted folders on spaces, shared with persons and groups.
- **Folders kept in step** with a computer, and with other devices without a server (`kernoid-tui sync`).

### Spaces and the relay

- **Spaces** (KPR 0012): end-to-end encrypted logs and originals among devices and persons, with post-quantum key
  exchange, written offline and synchronised through a relay that sees no content – or directly among devices (`peer`).
- **The relay** is part of kernoid, a program of its own – `kernoid-relay`, on one SQLite file or PostgreSQL, without
  accounts –, or built into another program. Refusals carry a fixed `code`.

### Web app, app and terminal app

- **Web app:** mail, calendars, tasks, contacts, files, notifications, one's own account and data, and the
  administration of tenant and instance; for keyboard and phone, light and dark, in English and German.
- **App kit** (Flutter packages) with mail, calendars, contacts, files, tasks and the inbox of notices, for kernoid's
  app and for others; files show in Finder, the Files app and Explorer.
- **Terminal app** with the same areas, encrypted mail, calendars and address books among them.

### Administration, privacy and limits

- **One administration API** in REST and GraphQL, mostly also on the command line (KPR 0024): pages with cursors, whole
  objects as answers, `ETag` and `If-Match`, idempotency keys, problems a program can read; what a request names and
  kernoid does not know is refused. Nobody grants what they do not hold, nor changes the logins of stronger accounts or
  opens their data.
- **Deleting for good:** accounts and tenants, through every store, and again after an older backup is restored.
- **Privacy** (KPR 0020): export, erasure, restriction, holds, retention and consents, by the administration and by
  people themselves. What a hold covers cannot be deleted for good.
- **Limits** (KPR 0021) on recipients, link uploads and requests without a login, over all processes.
- **Notifications** (KPR 0019): one inbox over all programs, by push and mail as each person chose. **Webhooks** tell
  services outside of administrative events, signed.

### SDKs and crates

- **`@kernoid/sdk`** (TypeScript, npm) and **`kernoid_sdk`** (Flutter, pub.dev), both MIT: login, typed JMAP, a copy
  kept in step, push, and a to-do app as the example; `@kernoid/sdk/testing` stands in for a server in tests. Begin with
  [Connect your app](https://kernoid.dev/connect-your-app/).
- **The kit** (`kit/`, MIT, crates.io): `kernoid-client`, `kernoid-spaces`, `kernoid-crypt`, `kernoid-access`,
  `kernoid-jobs`, `kernoid-search`, `kernoid-proof`, `kernoid-http` and more.
- **For servers** (AGPL): `kernoid-auth` for logging in; `kernoid-platform` with access, jobs, limits, notifications,
  privacy and webhooks, each a feature, in PostgreSQL and SQLite through `kernoid-db` (KPR 0025); `kernoid-runner` for
  jobs on other machines; or kernoid itself built into the program (`kernoid_server::embedded`), with the program's own
  data in exports and erasures. See [Building on kernoid](https://kernoid.dev/building-on-kernoid/).

### Operation

- **One program with roles and services** on PostgreSQL, with S3, a folder or the database for contents: from everything
  on one machine to identity or a relay alone. Contents are encrypted per tenant; everything the main key seals can be
  sealed again with a new one (`kernoid keys rewrap`, `keys status`).
- **Ways to run it:** Docker Compose, a Kubernetes operator with a Helm chart, a NixOS module. `kernoid bootstrap` makes
  the first instance, tenant and administrator.
- **TLS** by itself, with certificates from files or an ACME CA, or behind a proxy. **A proxy has to be named** in
  `http.trusted_proxies`, and only the headers named by `http.forwarded_headers` are read: `X-Forwarded-*`, unless told
  otherwise ([Operations](https://kernoid.dev/operations/#tls-and-reverse-proxies)).
- **Certificates of one's own CA** for what kernoid calls: `outbound.ca_roots`.
- **Modules** for virus scanning (ClamAV) and video meetings (Jitsi); health, metrics and traces.
- kernoid's own parsers – mail, calendars, HTML, XML, certificates and more – are bounded in time and memory and fuzzed
  weekly.

## [0.9.1] – 2026-12-22

Security and corrections. **Update every installation that receives mail or shares calendars.** **Upgrading:** run
`kernoid migrate` (migration 0113). Clients of calendars shared with someone fetch these once anew.
Accounts restricted by 0.9.0 (an erasure in its grace period or held) count as deactivated: if such a request is
withdrawn or released afterwards, an administrator reactivates the account.

### Security

- **Input that ended the process or kept it busy**, found by fuzzing kernoid's own parsers. An invitation in a mail from
  anyone whose domain passes DMARC could carry the first four:
  - calendars and contact cards with blocks nested without end overflowed the stack and ended the process; now 16 deep
    at most;
  - a recurrence rule with a `BYDAY` that ends within a character panicked;
  - rules that recur by the second, or ask for millions of occurrences a year, were followed one by one; now there is a
    budget of work – what lies beyond it is reported as incomplete – and the time before the range asked for is passed
    over;
  - many overrides of events, and many folded lines, took time with their square;
  - so did subjects of nothing but list markers, and domain labels of thousands of characters – now 1,000 at most;
  - `nameMatch` of files with many `*`, IMAP sequence sets with thousands of ranges, CBOR maps with many keys or great
    lengths announced, and ZIP archives with entries over the same bytes or places beyond any archive.
- **Private and confidential events in shared calendars** (KPR 0004, 9.1): `CLASS` / `privacy` was stored but not
  applied – whoever a calendar was shared with at `read` or more could read title, description, place and participants
  of private events and see confidential ones, over CalDAV and JMAP, and with `write` change them. Now others see of a
  private event only its time, and nothing of a confidential one – in reading, search, synchronization, copies and
  free/busy –, and only the owner of the calendar changes either. `*/changes` of calendars and contacts no longer names
  objects of collections that are not shared with the caller. An unknown `privacy` counts as private and is no longer
  dropped.
- `kernoid-groupware`: reading and writing events takes a `Viewer` – the owner, or a guest – instead of the account's
  id.

### Fixed

- `kernoid-crypt` in WebAssembly no longer chooses where random numbers come from: every use of `seal` or `secret` on
  `wasm32-unknown-unknown` turned on getrandom's `wasm_js`, so that a program with a backend of its own did not compile.
  Only `openpgp-wasm`, made for web pages, does it still. A program for the browser that relied on it adds
  `getrandom = { version = "0.4", features = ["wasm_js"] }` itself.
- **Changes got lost** when one change touched more objects than a client asks for at once – a folder, calendar or
  mailbox deleted with its contents, many notifications marked together: `FileNode/changes`, `CalendarEvent/changes`,
  `ContactCard/changes` and `Notification/changes` told of a part and claimed there was no more, `Email/changes` told of
  more than `maxChanges`. They now answer `cannotCalculateChanges` (RFC 8620, 5.2) and the client reads everything
  anew. `Notification/changes` also reported notices as updated that it had never reported as created, and
  `Thread/changes` threads as updated that were gone. One journal helper serves all of them (`kernoid_store::journal`);
  the `changes` of `kernoid-files` and `kernoid-platform` (`notify`) return its type.
- **Lifting a restriction** (KPR 0020: an erasure withdrawn, a release) no longer reactivates an account an administrator
  or a directory had deactivated, and reactivating an account no longer lifts a restriction: `account.restricted` and
  `account.restriction_lifted` are events of their own, `PATCH /v1/accounts/{id}` answers 400 where the account stays
  restricted.
- `maxObjectsInSet` (500) holds for every `*/set`, `*/copy` and `*/import` (RFC 8620, 5.3); calendars, events, contacts,
  notifications, submissions, keys, vaults and links took any number. The SDK splits longer imports of contacts and
  events; the terminal app 0.9.0 cannot import more than 500 at once into this release.
- The SDK reads a file store of more than 500 files and folders (`kernoid_client::files::snapshot`) – before, the first
  synchronization of such a store failed with `requestTooLarge`.

## [0.9.0] – 2026-12-20

The building blocks for programs (KPR 0014–0021), service accounts, digital credentials (KPR 0022), fewer and
renamed crates, and kernoid's own code in place of many dependencies – cryptography in `kernoid-crypt`, encodings in
`kernoid-codec`, markup in `kernoid-markup`, DANE on kernoid's own X.509. **Upgrading:** run `kernoid migrate`
(migrations 0070–0112). Crates were renamed or folded into features – the old crates get a last version 0.9.0 that only
names their successor:

| Up to 0.8.6 | From 0.9.0 |
|---|---|
| `kernoid-identity` | `kernoid-accounts` |
| `kernoid-oidc` | `kernoid-passport` |
| `kernoid-ldap` | `kernoid-passport`, feature `ldap` |
| `kernoid-events` | `kernoid-store`, module `events` |
| `kernoid-module`, `kernoid-clamav`, `kernoid-jitsi` | `kernoid-modules` (features `clamav`, `jitsi`) |
| `kernoid-log` | `kernoid-base`, feature `log` |
| `kernoid-vault` | `kernoid-spaces`, feature `vault` |
| `kernoid-sync` | `kernoid-client`, feature `sync` |
| `kernoid-e2e` | `kernoid-crypt`, feature `openpgp` |
| `kernoid_proof::{x509, ocsp, cms}` | `kernoid_crypt::pki` |

New crates: `kernoid-codec`, `kernoid-markup`, `kernoid-credentials`, `kernoid-proof`, `kernoid-access`,
`kernoid-search`, `kernoid-jobs`, `kernoid-privacy` (kit, MIT) and `kernoid-accounts`, `kernoid-passport`,
`kernoid-platform`, `kernoid-modules`, `kernoid-runner` (server, AGPL). Releases are published by
`.github/workflows/release.yml`. The sections below say what else changed.

### Added

- **Digital credentials, the open points** (KPR 0022; migration 0111): OpenID4VCI's **authorization code flow** –
  pushed authorization requests (`/credentials/<tenant>/par`) with PKCE `S256`, `/credentials/<tenant>/authorize`, the
  person agreeing in the login UI (`/login/wallet`, REST `/v1/credentials/authorization…`, GraphQL
  `credentialAuthorization`, `approve…`/`declineCredentialAuthorization`), the code at the token endpoint; **wallet
  attestation** (draft-ietf-oauth-attestation-based-client-auth-12, the kit's `attestation`) per tenant – `off`,
  `optional`, `required` – at the PAR and token endpoints, with PoP or the combined DPoP mode (REST
  `/v1/credentials/issuer`, GraphQL `credentialIssuerSettings`); the **W3C Digital Credentials API** – presentations
  started with `dc_api`, the signed request object handed to the browser, its answer verified against the instance's
  origins (`/v1/credentials/presentations/{id}/dc-api`, GraphQL `submitDcApiPresentation`), the kit's
  `openid4vp::read_dc_api_request` and `holder::present_over_dc_api` – and the login UI logging in with credentials
  (the browser's API – when no wallet answers there, a link for a wallet on the device and a QR code); **trusted lists** (ETSI TS 119 612 in
  XML with an enveloped XAdES signature, checked strictly on kernoid's own XML – `kernoid_passport::xml`, which SAML
  now shares) as a trust configuration's source of anchors, lists of lists with pointers, read by the worker when due
  (`/v1/credentials/trust/{id}/refresh`, GraphQL `refreshCredentialTrustedList`); the web app's administration of
  credentials (keys, trust configurations, purposes, types, offers, issued credentials, status lists).
- **Digital credentials, the last open points** (KPR 0022; migration 0112): **deferred issuance** (OpenID4VCI 1.0,
  9) – a credential type may need an administrator's approval (`approval`); the wallet gets a `transaction_id` and asks
  `/credentials/<tenant>/deferred_credential`; waiting requests in REST (`/v1/credentials/deferred`,
  `…/{id}/decision`), GraphQL (`deferredCredentialRequests`, `decideDeferredCredential`), the CLI and the web app's
  tab “Waiting”; the **attestation challenge endpoint** (`/credentials/<tenant>/challenge`, draft 12, 6.3);
  **registration certificates** of relying parties (ETSI TS 119 475, `rc-wrp+jwt`) and the registrar's dataset per
  purpose, checked against the purpose's query and sent in `verifier_info` as ETSI TS 119 472-2 profiles it – the kit's
  `kernoid_credentials::registration` reads, verifies and compares them; credentials issued to accounts that are
  deactivated or erased are **revoked** by the worker (`kernoid.credentials.revoke_inactive`); trusted lists signed
  with **RSASSA-PSS**, and **lists of trusted entities of ETSI TS 119 602** in JSON with their compact JAdES baseline B
  signature; **CLI commands** for every credentials endpoint of the REST API (`kernoid credentials change-trust`,
  `refresh-trust`, `issuer`, `set-issuer`, `change-purpose`, `change-type`, `offers`, `withdraw-offer`, `deferred`,
  `approve`, `decline`, `issued`, `status-lists`, `links`, `unlink`).
- **Markdown** (the kit's `kernoid-markup`, MIT, feature `markdown`): kernoid's own CommonMark 0.31.2 parser and
  renderer, without dependencies, written from the specification – all 652 of its examples pass. `to_html` is safe
  to show by default (raw HTML escaped, `javascript:`, `vbscript:`, `file:` and `data:` URLs dropped; options for
  trusted input and for `data:` images), `to_text` gives plain text. GitHub's tables, strikethrough, autolinks and task
  lists are options, off by default, tested with the GFM specification's examples. Near-linear time on cmark's
  pathological inputs, no recursion on deeply nested ones.
- **Digital credentials** (KPR 0022): the kit crate `kernoid-credentials` (MIT) – JOSE on aws-lc-rs (JWS, JWE with
  ECDH-ES and AES-GCM, JWK thumbprints), SD-JWT (RFC 9901) with key binding, SD-JWT VC (`dc+sd-jwt`) issued and
  verified with issuer keys from `x5c` chains or issuer metadata, Token Status Lists, DCQL, OpenID4VP 1.0 (signed
  request objects with `x509_hash:` and `x509_san_dns:`, `direct_post.jwt` responses, `request_uri_method=post`),
  OpenID4VCI 1.0 (offers, metadata, proofs, the pre-authorized code flow, DPoP) and the holder's part (which held
  credentials answer a request, what each would show, a response with only that). The SDK's feature `credentials`
  carries a wallet's steps over the network (`kernoid_client::credentials::Wallet`); the bridge's `CredentialWallet`
  and the package `kernoid_credentials` (`CredentialsFeature`) keep credentials sealed on the device and answer
  verifiers whose access certificates chain to the anchors the app names. Written from the specifications with their
  test vectors. ISO/IEC 18013-5 mdoc with the feature `mdoc` (COSE, the mobile security object, device authentication
  over OpenID4VP's session transcripts, status lists as CWT). On the server, the feature `eudi` of `kernoid-passport`
  (on in kernoid's default build; migration 0110): kernoid verifies presentations for a tenant's purposes – checks,
  and logins with credentials linked to an account (session check `credential`, `amr` `vc`) – with an access key and
  trust configurations of the instance, and each tenant issues credential types of its own (SD-JWT VC and mdoc, the
  pre-authorized code flow with DPoP, status lists of the instance as JWT and CWT). REST below `/v1/credentials/`,
  GraphQL, `kernoid credentials`; the wallets' endpoints below `/credentials/` and `/.well-known/`. `kernoid_accounts`'
  `certificate::Params::authority` makes CAs with key usage.
- **Service accounts** (KPR 0003, 9): accounts of the kind `service` for software acting on its own, with secrets
  (`kss1.…`, kept as their hash, at most five, each with an optional expiry) and project roles; OAuth's client
  credentials grant at `/oauth/v2/token` gives them a JWT access token for one project
  (`scope=urn:kernoid:project:id:<project>`). REST `/v1/service-accounts…`, GraphQL, the CLI's
  `kernoid account add-service|service-accounts|service-secret`; kernoid-auth's `verify_service_token`. Migration
  0101.
- **Evidence packages and time stamps** (KPR 0015, building block A): the kit crate `kernoid-proof` (MIT) with the
  program of the same name. RFC 3161 time stamps with the profile of RFC 5816 over signed checkpoints and heads
  (`stamp_signed`, kept as events of kind `kernoid_timestamp`), every check of a token – signed attributes,
  signature, the TSA's certificate and its chain to anchors the verifier names, CRLs carried along; the evidence
  package `.kproof` (canonical JSON) with its builder, and `verify(&package, &trust, now)`, a pure function whose
  report says which facts hold and what each rests on. `kernoid-proof verify <file> --trust-key … --trust-tsa …`
  and `kernoid-proof show <file>` print it in German or English. DER, X.509 and CMS are kernoid's own; signatures
  through aws-lc-rs. No TSA is preset.
- **Access by relationships** (KPR 0016): the kit's `kernoid-access` (MIT) – a schema language with unions,
  intersections, stratified exclusion, subject sets, follows, everyone of a type, who may grant a relation
  (`granted by`), validity in time (`valid at most`, `valid from now`) and assertions (`never`, `within`, `apart`);
  `check`, `explain`, `list_objects` and `list_subjects` at a point in time and history, with limits that fail instead
  of saying no; verifiable proofs (server-signed, or on signed events); capabilities as links whose tokens can only be
  narrowed and are revoked through their tuple; tuples replayed from a log's events; the contextual tuples of a
  login. The server's `kernoid-platform` (feature `access`, `kernoid_platform::access`) keeps a program's tuples in PostgreSQL with revisions and history – in the
  program's own database, with migrations of their own; kernoid itself does not use it yet.
- **Search on the device** (KPR 0017, building block C of KPR 0014): the kit's crate `kernoid-search` (MIT) – full-text
  search over spaces of streams, vaults on spaces and decrypted end-to-end encrypted mail, in the device's own database
  (SQLite FTS5, no new dependency). Kernoid's own word cutting (UAX #29 for letters and digits), folding (Unicode 17.0's
  decompositions; `Müller`, `Mueller` and `Muller` find each other), German and English stemmers following Snowball
  (all words of Snowball's vocabularies pass) and query language (terms, prefixes, phrases, `-`, `OR`, groups, fields,
  facets, `date:` ranges; bounded, never passed to FTS5's syntax); rounds from a source through the program's indexer,
  ranking by weighted fields, snippets, facet counts, results filtered by the program's permissions. Removed documents
  leave nothing in the store's bytes. `kernoid_spaces::store::Store::stream_stamps` for it.
Jobs and schedules for kernoid and for programs (KPR 0018): kernoid's background work runs as jobs of a queue in
PostgreSQL, which programs use in their own database, and runners execute jobs on other machines. Migrations 0080 and
0081. Privacy (KPR 0020): accounts can be erased, and personal data in account events is sealed under a key of
the account. Migration 0100.

- **`kernoid-jobs`** (kit, MIT): cron expressions with time zones and daylight saving time, schedules with a policy for
  missed runs, backoff with jitter, and a queue on devices on SQLite.
- **`kernoid-platform` (feature `jobs`, `kernoid_platform::jobs`)**: a durable queue in PostgreSQL – jobs added in the caller's transaction, keys that deduplicate or
  run one at a time, schedules whose runs are made once however many processes run, leases with heartbeats, retries,
  failed jobs kept until handled, a worker with metrics; its migrations run in a program's own schema with a history of
  their own.
- **Runners:** the protocol in `kernoid-platform` (feature `jobs`) (routes a program mounts) and the binary `kernoid-runner`, which runs
  jobs as processes or containers (podman, docker) on another machine. Runners log in as service accounts of the
  program's project with the role `runner` (`runner::ServiceAccounts`, feature `service-accounts`; `kernoid-runner --issuer
  --client-id --project`, fetching its tokens itself), or with tokens the operator handed out (`StaticTokens`).
- **`kernoid jobs`** on the command line: list, show, retry and cancel jobs; list, pause and resume schedules.
- **`Embedded::start_with_jobs`:** a program that builds kernoid's identity in runs its own jobs with kernoid's.

- **Privacy: inventory, export, erasure, restriction, retention, holds and consents** (KPR 0020): the kit's
  `kernoid-privacy` (erasable payloads, the rules of retention and holds, requests and their periods, consents, the
  export archive with its manifest – a ZIP by kernoid's own writer and deflate, and a reader that checks it) and the
  server's `kernoid-platform` (feature `privacy`) (requests carried through every holder by the role `worker`, holds that turn an erasure
  into a restriction, the record of an erasure without personal data, the list of erased subjects in object storage
  that erases again after a restore). **An account can be erased** (`account.erased`); exports and erasures of mail,
  calendars, contacts and files, the API and the views are still to come.

- **Notifications** (KPR 0019, building block E): the crate `kernoid-platform` (feature `notify`) and the service `notifications` (on by
  default). Programs – a service account with the project role `notify`, by its bearer token –
  declare kinds (`POST /v1/notify/kinds`) and send notices (`POST /v1/notify/notices`, links only to their own hosts,
  recipients only of tenants that may use them); accounts read, mark, archive and remove them and set their
  preferences (`/v1/account/notifications…`, GraphQL, JMAP `Notification/*` and `NotificationPreference/*` with the
  capability `https://kernoid.dev/jmap/notifications`, the SDK's `kernoid_client::notifications`); a tenant's
  administrators set defaults and mandatory kinds (`/v1/tenant/notify/defaults`, permission `tenant.notify.manage`,
  event `tenant.notify_default_set`). Delivery by Web Push (a `StateChange` of `Notification`, without content) and
  mail (with one-click unsubscribe, RFC 8058, except for security kinds), with collections, quiet hours, limits per
  recipient and retries, in the role `worker`. Content is sealed with the tenant's key; notices sealed by a device
  are stored as they came. Migration 0090.

### Changed

- **Previews are readable text** (kernoid-markup, kernoid-mime): the preview of an HTML mail – stored with the email,
  JMAP's `preview`, the encrypted summary – no longer shows link targets, list markers, quotation prefixes or rules
  (`kernoid_markup::html::to_preview`, `PartRef::preview_text`); only new mail gets it, stored previews stay. The full
  plain text – search text, Sieve, replies, the SDK's `Email::text` – keeps them. Markdown likewise:
  `markdown::to_preview`, and `markdown::to_text` is now the full rendering with `> ` before quotations and links as
  `text <url>`.
- **Digital credentials, checked against the final texts** (KPR 0022) – on the wire: requests over the Digital
  Credentials API carry no `state` and their responses must not (OpenID4VP 1.0, A.2), and the page hands back
  `{"response": …}` only; encrypted responses must name the verifier key's `kid` (OpenID4VP 1.0, 8.3); PoP JWTs of wallet attestation
  must carry a challenge from the new challenge endpoint (draft 12, 6.1) – wallets without one are answered
  `use_attestation_challenge` with a fresh challenge in `OAuth-Client-Attestation-Challenge`; the issuer metadata no
  longer names a `notification_endpoint` kernoid did not serve, and names `deferred_credential_endpoint` when a type
  needs approval; the server metadata names `challenge_endpoint` when attestation is on. Stored: migration 0112
  (purposes' registration certificate and dataset, types' `approval`, attestation challenges, deferred requests).
  Trusted lists canonicalized inclusively stay refused – ETSI TS 119 612, B.1 requires exclusive canonicalization.
- **DANE checks chains with kernoid's own X.509** (`kernoid_crypt::pki::tls`, a new profile for TLS servers' certificates
  beside `pki::x509`'s, which stays as strict as it was): RSA, ECDSA on P-256, P-384 and P-521, Ed25519; the anchor a
  DANE-TA record names is a name and a key with its certificate's name constraints (and its path length for a record
  of the whole certificate), not checked as a CA by itself; the chain below by RFC 5280 with `serverAuth` and name
  constraints; host names by RFC 6125 and RFC 9525. `kernoid-smtp` no longer depends on rustls-webpki itself (rustls
  still brings it). The check now runs in the TLS handshake through kernoid's own rustls `ServerCertVerifier`
  (`kernoid_smtp::dane::Verifier`) instead of after it. What the check through rustls-webpki delivered is still
  delivered (pinned by tests), with three deliberate differences: an intermediate whose key usage lacks `keyCertSign`
  is refused (RFC 5280, 4.2.1.3); of several digests of one usage and selector only the strongest counts (RFC 7671,
  9); and a "2 1 0" record vouches for the topmost certificate its key signed when the server does not send the
  authority's certificate (RFC 7671, 5.2.3). Nothing stored or on the wire changes.
- **Digital credentials on the wire** (KPR 0022): a started presentation's `uri` may be empty (over the Digital
  Credentials API) and comes with `qr_code` (REST) – GraphQL's `StartedPresentation.uri` is nullable now; a trust
  configuration's event takes an optional `trusted_list` (events stored before read as before); the issuer's
  authorization server metadata names the authorization endpoint, PAR (required), PKCE `S256`,
  `authorization_details_types`, `scopes_supported`, `authorization_response_iss_parameter_supported` and – when wallet
  attestation is not off – its methods and algorithms; credential access tokens name account and type themselves (the
  migration fills them from their offers). `kernoid_passport::saml::{dom, keys}` moved to `kernoid_passport::xml`
  (re-exported from `saml`), with a node limit; `Oidc::start_presentation` takes `dc_api`, `credential_token` the
  wallet's attestation headers.

- **The spaces seal through `kernoid_crypt::seal`, and are a feature of their own** (`kernoid-crypt`'s `spaces`, on by
  default): envelopes, chained space keys, the records, originals and chained keys of streams and seals to hybrid keys
  (`pq::seal`) use `seal::seal_detached`/`open_detached` – new, the same XChaCha20-Poly1305 with the nonce kept apart
  – instead of the AEAD of their own. Nothing sealed changes: what 0.8.6 sealed keeps opening, and the same key and
  nonce seal to the same bytes (`kit/crypt/tests/sealed.rs` and `tests/data/sealed-0.8.6.json` pin it). The keys of a
  space, `pq`, `signed` and `stream` need `spaces`, which takes `seal`; a crate using only `seal`, `jose`, `pki` or
  the other features turns the default off and builds none of HPKE, ML-KEM, ML-DSA, Ed25519 or X25519 –
  kernoid-privacy and kernoid-credentials do.
- **Issuing certificates moved into `kernoid-crypt`** (`kernoid_crypt::pki::issue`, feature `pki`): the keys,
  certificates and PKCS #10 requests kernoid makes – the SAML key's, ACME's, the CAs and keys of digital credentials,
  those of tests – instead of `kernoid_accounts::certificate`; `Params`' times are kernoid-codec's `Time`, the error
  is `IssueError`, `Params::signed_for` certifies a public key alone and `Params::signer` writes a signing end
  entity's `basicConstraints` and `keyUsage`. What it writes is the same byte for byte for the same key, serial and
  input (pinned by tests, with the certificates of x509-cert 0.2.5 before). kernoid-credentials' test CA (`testing`)
  issues through it. The key of a certificate is `kernoid_crypt::jose::PublicKey::from_certificate` (with `pki` and
  `jose` or `cose`; also `from_spki` and `to_spki`) instead of `kernoid_credentials::trust::certificate_key`, and
  SAML's certificate keys and signatures (`kernoid_passport::saml::keys`) are crypt's keys with
  `PublicKey::verify_fixed` – RSA or ECDSA with the hash named apart from the key; the algorithm URIs stay SAML's.
  SAML providers' RSA keys must now have at most 8192 bits (as everywhere else). DANE checks chains through
  `pki::tls`, a profile of its own (see "DANE checks chains with kernoid's own X.509").
- **Checking X.509 moved into `kernoid-crypt`** (feature `pki`): the checks of certificates, CRLs and chains to
  anchors (`x509`), OCSP (`ocsp`, RFC 6960), CMS `SignedData` of one signer (`cms`) and the `Transport` they fetch
  through are `kernoid_crypt::pki` instead of `kernoid_proof::{x509, ocsp, cms}`. kernoid-proof keeps RFC 3161, its
  events, `.kproof` and the program, on crypt's `pki` (it still re-exports `Certificate`, `Transport`, `der` and
  `time`); kernoid-credentials' `trust` and kernoid-passport's credentials (feature `eudi`) check their chains there
  and no longer depend on kernoid-proof. What is accepted or refused is unchanged.
- **One sealing in `kernoid-crypt`** (feature `seal`, `kernoid_crypt::seal`): XChaCha20-Poly1305 for one message
  (`seal`, `open`: nonce, ciphertext, tag, bound to associated data) and kernoid's STREAM construction
  (`seal::chunks`), in place of three sealings of their own – kernoid-store's `crypto` (with `crypto::chunks` and
  `seal_secret`/`open_secret`, which are gone: `kernoid_crypt::seal::{seal, open}` or `MainKeys::seal_secret`),
  kernoid-privacy's erasable payloads and kernoid-spaces' sealed store of vaults. `kernoid_store::crypto` keeps what is
  the store's own – the main key's fingerprint, wrapped tenant keys, sealed objects bound to path and key number – on
  it, and re-exports `Key` and `SealError` (until now `CryptoError`). Nothing stored changes: sealed objects, secrets,
  wrapped keys, erasable payloads and sealed stores keep opening and seal to the same form (tests pin what was sealed
  before). kernoid-privacy, kernoid-store and kernoid-spaces no longer depend on chacha20poly1305 themselves.
- **Web Push encryption, password hashing and one-time passwords are in `kernoid-crypt`** (the kit, MIT), each a
  feature: `ece` – RFC 8291's message encryption in RFC 8188's `aes128gcm`, now both directions, so that apps can
  decrypt what a server pushed (`kernoid_crypt::ece`: `encrypt`, `decrypt`, `EcdhKey`, the content coding as
  `ece::aes128gcm`; from kernoid-server's `web_push.rs`, where VAPID stays); `password` – Argon2id as PHC strings with
  the costs `Cost::LOGIN` and `Cost::PROTECTED_KEY` (`kernoid_crypt::password`; from `kernoid-accounts`, which keeps
  its policy; the OpenPGP protected copies take their cost from it); `otp` – HOTP and TOTP with SHA-1, SHA-256 and
  SHA-512 (`kernoid_crypt::otp`; from `kernoid-accounts`' `mfa`, which keeps the secret, the URI and its QR code).
  Tested against the examples of RFC 8188 and 8291 and the vectors of RFC 4226 and 6238. Nothing stored or sent
  changes: hashes made before keep verifying (pinned in `kit/crypt/tests/password.rs`), push messages and codes stay
  byte for byte the same. The server takes argon2 0.5.3 – the version rpgp takes – instead of 0.6.0.
- **Secrets and PKCE are in `kernoid-crypt`** (the kit, MIT), the features `secret` and `pkce`: random bytes and
  bearer tokens, the SHA-256 they are stored and found by, comparing in constant time, HMAC-SHA-256 as a keyed hash
  and codes over an alphabet without bias (`kernoid_crypt::secret`: `fill`, `random`, `token`, `token_of`,
  `lookup_hash`, `eq`, `keyed`, `below`, `code`), and PKCE's S256 (`kernoid_crypt::pkce`: `verifier`, `challenge`,
  `valid`, `verify`) – in place of the copies in kernoid-accounts (sessions, app passwords, file links, service
  secrets, SCIM tokens, registration codes, recovery codes – their hash stays the account's), kernoid-auth (login
  state, PKCE, session ids), kernoid-passport (codes, tokens, device codes, PKCE on both sides, credentials' nonces
  and subject keys), kernoid-platform (unsubscribe tokens, runners' static tokens, keyed hashes of erased subjects –
  `privacy::keys::keyed_hash` is gone: `kernoid_crypt::secret::keyed`), kernoid-mail (SRS), the SDK (`oidc`,
  `credentials`) and `otp`. The Web Key Directory's hash moved from `kernoid_accounts::openpgp::wkd_hash` to
  `kernoid_crypt::openpgp::wkd_hash`, on kernoid-codec's new `base32::Z_BASE_32`. Tested against FIPS 180-2, RFC
  4231, RFC 7636 and the WKD draft. Nothing stored or sent changes: tokens keep their form, and hashes of stored
  secrets, recovery codes and subject keys are pinned by tests (`*_stay_as_they_were`). Codes a person types – device
  user codes, registration codes, six-digit transaction codes – and the index of an issued credential in its status
  list are now drawn without bias. kernoid-platform no longer depends on aws-lc-rs, kernoid-auth and
  kernoid-passport not on getrandom, the SDK not on getrandom or sha2. kernoid-markup's `markdown` normalizes URLs
  with kernoid-codec's `percent` (its one dependency, the same output).
- **One JOSE and COSE: `kernoid-crypt`'s features `jose` and `cose`.** JWS (compact and flattened), JWK and JWK Sets
  with thumbprints, JWT claim checks with the caller's time and leeway, JWE with ECDH-ES and AES-GCM, COSE_Sign1 and
  COSE_Key – tested with the vectors of RFC 7515, 7517, 7519, 7638, 8037 and 9052 – now live in `kernoid_crypt::jose`
  and `kernoid_crypt::cose`, and kernoid-credentials (its module `jose` is gone: use `kernoid_crypt::jose`; `mdoc`'s
  COSE moved too), kernoid-passport (ID and access tokens, its JWKS), kernoid-auth (ID tokens of other providers),
  kernoid-server (ACME's JWS, Web Push's VAPID tokens), kernoid-modules (Jitsi's HS256 tokens) and kernoid-accounts
  (passkeys' COSE keys) use them. What goes on the wire is the same byte for byte (pinned by tests); stored passkeys,
  signing keys, ACME accounts and VAPID keys keep reading. Stricter on what is read: a header with an unknown `crit` is
  refused everywhere (ID tokens of other providers, ID-token hints, service-account tokens); JWKs with private members
  are refused; the points of EC keys in a provider's JWK Set are checked to lie on their curve; ID tokens of other
  providers are refused before their `nbf` and when a claim has the wrong type; COSE device keys of mdocs with private
  members or an `alg` that does not fit the key are refused; RSA keys from certificates must be 2048 to 8192 bits. New
  ACME account keys are stored as PKCS #8 v1 (both forms are read). `kernoid_credentials::trust::certificate_key` is
  the public key of a certificate. Part of the external audit before 1.0.
- **`kernoid-oidc` is now `kernoid-passport`** – how kernoid and other software trust each other about people: kernoid
  as OpenID provider and logging in through other OpenID providers (always), SAML 2.0 providers with the feature
  `saml`, and the LDAP directory with the feature `ldap`, which moved here from `kernoid-accounts` (`kernoid_passport::ldap`;
  `kernoid-accounts` has no feature `ldap` any more and keeps `Identity::directory` and `program_login`, what the
  directory serves). kernoid-server has a feature `saml`, on by default; without it the routes under `/idp/saml/`
  and the SAML keys in REST and GraphQL are not built, and stored SAML providers are kept but refused. The binary
  builds both features in – nothing changes for those who run kernoid. `kernoid-oidc` stays on crates.io at 0.8.6
  and is yanked.
- **`kernoid-codec`** (kit, MIT): kernoid's one implementation of encodings, each a feature – among them `cbor`
  (RFC 8949: the passkeys' strict decoder moved here, with profiles for tags, floats and the deterministic encoding,
  and a new encoder that always writes section 4.2.1's deterministic form; tested with appendix A), `qr` (the TOTP
  setup's QR encoder, moved from `kernoid-accounts`, its symbols unchanged), `quoted-printable` (one implementation
  for kernoid-mime and kernoid-pim – what they read and write stays byte for byte as it was –, and a strict reader
  that says why it refuses), `idna` (UTS #46's ToASCII and ToUnicode and Punycode, RFC 3492, kernoid's own: tables
  generated from Unicode 17.0's files, every line of IdnaTestV2.txt and RFC 3492's samples pass) and `protobuf`
  (the wire format: the OTLP exporter's writer, moved here, and a reader).
- **kernoid-smtp no longer depends on the crate idna**: addresses and MTA-STS hosts go to ASCII through
  `kernoid_codec::idna::domain_to_ascii` – the same profile (nontransitional, CheckBidi and CheckJoiners on, hyphens,
  STD3's rules and lengths not checked). The crate stays in the server's lock file through url and hickory. A quoted-printable
  vCard 2.1 value that ends in `=` and white space now loses both, as a soft line break (before, both were kept).
- **Percent-encoding and form bodies from kernoid-codec** (feature `percent`): percent-encoding (RFC 3986, 2.1) with
  the sets kernoid uses and `application/x-www-form-urlencoded` (the WHATWG URL Standard's serializer and parser, and
  a strict reader), kernoid's own. The crates `percent-encoding` and `form_urlencoded` are no longer used directly
  (WebDAV's hrefs, OTLP's resource attributes, SAML's redirect binding, the login UI's fragments, OAuth's client
  authentication, the WKD lookup, the Jitsi login link, the TOTP URI, the SDK's token requests and the tests); `url`
  and others still bring them into the lock files. The encoders written by hand in kernoid-dav, kernoid-sieve
  (`:encodeurl`), kernoid-smtp (SPF's macros), kernoid-mime and the OpenPGP composer (RFC 2231's values),
  kernoid-blob (Signature Version 4), the SDK (URL templates, the D-Bus addresses of the key store) and
  kernoid-credentials (OpenID4VP's form bodies) use it too. URLs and bodies are byte for byte as before; strict
  readers – DAV paths, OpenID4VP's form bodies – now refuse an escape with a sign such as `%+f`, which they read as
  a byte before.
- **The web app and the login UI depend on less** (own code before dependencies): the administration's REST calls go
  through a small typed client of the web app's own (`web/app/src/admin/client.ts`, on the types openapi-typescript
  writes) instead of openapi-fetch; the icons are the 86 the app shows, copied from Lucide 1.57.0 (ISC; some from
  Feather, MIT) into `web/app/src/ui/icons.ts` and drawn by `Icon.svelte`, instead of `@lucide/svelte`; IBM Plex Sans
  (OFL) is served from `web/fonts/` – the same variable font files, cut by script – instead of
  `@fontsource-variable/ibm-plex-sans`; `@tsconfig/svelte`'s settings are in the tsconfig files.
- **The storage layer's STREAM is kernoid's own** (`kernoid_crypt::seal::chunks`): the STREAM construction of Hoang,
  Reyhanitabar, Rogaway and Vizár over XChaCha20-Poly1305 – 19 bytes of nonce, a 32-bit big-endian counter and a
  last-segment byte – written from the paper in place of the crate `aead-stream`. The format is unchanged: content
  sealed before opens byte for byte, and the same inputs seal to the same bytes (fixtures in
  `crates/kernoid-store/src/crypto/testdata/`). Part of the external audit before 1.0.
- **Markup in one crate**: the kit's new `kernoid-markup` (MIT, without dependencies) holds kernoid's one
  implementation of each markup language it reads, each a feature – `xml` and `html` below.
- **HTML as text from one converter** (`kernoid_markup::html`, feature `html`): the SDK's thorough converter – from
  the HTML standard's syntax, linear on any input, lists, quotations, links with their target – now also writes what
  the server stores and answers, in place of kernoid-mime's simple one: email previews and search text (kernoid-mail),
  JMAP's `preview` of parsed blobs and search snippets, Sieve's `body :text`, previews of decrypted mail in the kit
  (`kernoid_crypt::openpgp`, kernoid-search). It wraps lines at a width or, for previews and search text, not at all
  (`to_text(html, None)`). **Stored data stays as it is:** previews and search text of emails stored before keep the
  former converter's text; only mail stored from now on gets the new one – which differs a little (no line end after
  the last paragraph, paragraphs apart by a blank line, `text <url>` for links, `* ` before list items, `> ` before
  quotations, images' alternative text). `kernoid_mime::html_to_text`, `kernoid_client::html` and
  `kernoid_client::mail::html_to_text` are gone: use `kernoid_markup::html::to_text`, or `PartRef::plain_text`
  (new in kernoid-mime) for a part's text with HTML turned into text.
- **XML is read by kernoid's own reader.** `kernoid-markup` has the feature `xml`: a strict pull reader written from
  XML 1.0 (Fifth Edition) and Namespaces in XML 1.0, with `escape`. WebDAV, CalDAV and CardDAV bodies and SAML
  messages are read with it; quick-xml is gone. It refuses DTDs, entities other than the five predefined ones,
  processing instructions other than the XML declaration, encodings other than UTF-8, characters XML does not allow,
  duplicate attributes and undeclared prefixes (DAV keeps reading those as elements without a namespace). For DAV
  this is stricter than before: a processing instruction or a declared encoding other than UTF-8 is now refused
  (400) instead of ignored, an element may carry at most 256 attributes, a name at most 1024 bytes, and line ends in
  CDATA sections are normalized as in text.
- **One implementation of binary encodings for all of kernoid**: the new kit crate `kernoid-codec` (MIT), each
  encoding a feature – `base64` (RFC 4648: base16, base32, base64 and base64url, strict when reading, tested against
  the RFC's vectors), `der` (kernoid-proof's DER, with `time`), `ber` (BER with definite and indefinite lengths – LDAP's
  messages are read and written with it), `x509` (certificates, names, public keys, extensions, CRLs, and now PKCS #10
  requests, read and written, and PEM both ways, RFC 7468), `deflate` (deflate and inflate, inflating with a limit,
  refusing over-subscribed codes) and `zip` (kernoid-privacy's ZIP writer and reader). kernoid-proof re-exports `der`
  and `time` (`kernoid_proof::der`, `::time`), kernoid-privacy `zip`. The server's certificates and certificate
  requests (`kernoid_accounts::certificate`), SAML's certificate keys, DANE and ACME read and write X.509 with it,
  SAML's HTTP-Redirect binding deflates with it: x509-cert and miniz_oxide are gone (with der_derive, flagset,
  tls_codec and adler2 from the lock file), and the crates `base64` and `hex` are no longer kernoid's dependencies in
  any workspace (rpgp, reqwest, sqlx, axum, async-graphql and others still bring them). Certificates kernoid makes now
  carry their dates as RFC 5280 has them – UTCTime through 2049 – where x509-cert wrote GeneralizedTime; everything
  else is byte for byte as before.

- **Fewer crates, more features.** `kernoid-vault` is now the feature `vault` of `kernoid-spaces` (and `wasm` its web
  build), `kernoid-sync` the feature `sync` of `kernoid-client`; on the server `kernoid-identity` is `kernoid-accounts`
  (with the LDAP directory as its feature `ldap`, formerly `kernoid-ldap`), the modules are `kernoid-modules` with the
  features `clamav` and `jitsi` (formerly `kernoid-module`, `kernoid-clamav`, `kernoid-jitsi`), and the building
  blocks for programs on the server are `kernoid-platform` with the features `access`, `jobs`, `service-accounts`, `notify` and
  `privacy`. Paths move with them (`kernoid_spaces::vault`, `kernoid_client::sync`, `kernoid_platform::jobs` …);
  the old crates stay on crates.io at their last version and are yanked. The migrations of `access` and `jobs` keep
  their own history tables (`_kernoid_access_migrations`, `_kernoid_jobs_migrations`).
- **More crates folded in, names that say what they hold.** `kernoid-events` is now the module
  `kernoid_store::events` (the event store and its projections, unchanged); `kernoid-log` is now `kernoid-base` with
  the feature `log` (`kernoid_base::log`, with `checkpoint`). The features of `kernoid-platform` are named after the kit
  crates they serve: `grants` → `access` (`kernoid_platform::access`, the server side of `kernoid-access`; its
  migrations' history `_kernoid_access_migrations`, `sqlx-access.toml`, the channel `kernoid_access`), `queue` → `jobs`
  (`kernoid_platform::jobs`, the server side of `kernoid-jobs`; history `_kernoid_jobs_migrations`, the runtime grants
  `jobs_grant_runtime`, the channel `jobs_<schema>`, the metrics `kernoid_jobs`, `kernoid_jobs_lag_seconds`,
  `kernoid_jobs_attempts_total`, `kernoid_jobs_attempt_seconds`), `auth` → `service-accounts`. The storage layer's
  STREAM construction is `kernoid_crypt::seal::chunks`, so that "stream" means only KPR 0012's streams; sealed content
  is unchanged. `kernoid-events` and `kernoid-log` stay on crates.io at 0.8.6 and are yanked. **Upgrade:** the
  migrations 0080, 0081, 0100 and 0101 were changed before their release – a database migrated from an unreleased
  build of main must be made again.
- **`kernoid-e2e` is the feature `openpgp` of `kernoid-crypt`** (module `kernoid_crypt::openpgp`, with `keys`,
  `message`, `mime` and `compose` below it as before); its feature `wasm` is `openpgp-wasm`, built by
  `kit/crypt/scripts/build-wasm-e2e.sh` into the same `@kernoid/e2e`. rpgp and kernoid-mime come only with the feature,
  so the relay and `kernoid-spaces` do without them. The old crate stays on crates.io at 0.8.6 and is yanked.
- The v4 fingerprints of OpenPGP keys are computed with aws-lc-rs's SHA-1 (`kernoid-accounts`; the crate `sha1` is
  gone), and the SDK reads the system's time zone through jiff (the crate `iana-time-zone` is gone).
- **The KPRs are specifications:** each says what a part is and does – terms, rules, security considerations, open
  questions, references – and no longer tells its history or compares with other software (that is in `CREDITS.md`).
  Sections were renumbered; links to sections from before point near, not always exactly.
- **kernoid's design documents are KPRs** – *Kerna Protokola Regularo* – instead of RFCs, so that "KPR 0012" is never
  mistaken for an IETF RFC (`kpr/README.md`). They are cited as "KPR 0012" and lie in `kpr/` (until now `rfcs/`);
  the numbers stay, and entries of released versions below still say "RFC 00nn".
- **The role `worker` runs its work as jobs:** identity's clean-up, logout notifications, key rotation, certificate
  orders, DKIM keys, link notices, the scan of stored files and mail housekeeping are schedules of the queue – retried,
  visible with `kernoid jobs`, run once across processes. The outgoing mail queue, held submissions, Web Push and the
  modules' work stay as they are.

- **Personal data in account events is sealed** under a key of the account (KPR 0020, 2.3): addresses, names,
  usernames, contact addresses, linked providers' subjects, external ids, names of passkeys and app passwords. Erasing
  the account destroys the key; the events stay as written and read as erased. **Upgrade:** `kernoid migrate`
  (migration 0100) now also rewrites the account events written before – the one change `events` ever sees, by the
  owner role in batches, each read back before it commits – and needs `encryption.main_key` for it. Programs that
  embed kernoid's identity get the same from `Embedded::start`. An `EventStore` without an `Erasure` cannot read the
  sealed members: build stores for account events with `Identity::with_secrets`, or give them
  `kernoid_platform::privacy::erasure`.
- **The apps keep their logins in the system's key store through kernoid's own code** instead of the plugin
  flutter_secure_storage: the Keychain on macOS and iOS, the Credential Manager on Windows and the Secret Service on
  Linux through the SDK's new feature `keystore` (`kernoid_client::keystore`, with kernoid's own D-Bus client, moved
  there from the terminal app, which uses it too), the Android Keystore through Java in kernoid_native. kernoid_shell's
  `KeyStore` keeps the keys of before (`kernoid.login`, `kernoid.vaults.…`). **Upgrade:** what flutter_secure_storage
  kept is not carried over – everyone logs in to the apps once more, and the vaults on spaces of the device are set up
  again with their codes.
- **The kit's icons are its own font:** only the Lucide icons kernoid's apps use, cut from Lucide's font, as
  kernoid_ui's `KIcons` (the same `IconData` as before) – the package lucide_icons_flutter is gone. Programs use
  `KIcons` or bring their own icons.
- **kernoid's own logging, metrics, HTTP serving and program errors** – four dependencies fewer (`tracing-subscriber`,
  `metrics`, `axum-server`, `anyhow`): the logs of `kernoid`, `kernoid-runner` and `kernoid-operator` come from
  kernoid's own `tracing` subscriber (`kernoid_config::log`, feature `log`) in the same text and JSON lines as before,
  records of the `log` crate included; the OTLP exporter is a hook of it. `log.filter` and `RUST_LOG` take the same
  directives (`info,kernoid_smtp=debug`), except filters of spans and fields (`target[span{field}]=level`), which
  are refused. Metrics are recorded through `kernoid_platform::metrics` (counters, gauges, histograms, descriptions;
  a program building kernoid in installs its own `Recorder`) – the names and `/metrics` are unchanged. HTTP and HTTPS
  are served by kernoid's own loop on hyper-util and tokio-rustls, with the same TLS settings, handshake timeout and
  graceful shutdown. The programs' errors are `kernoid_config::error` – `kernoid-runner`'s library returns it instead
  of `anyhow::Error`.
- **Files added through a link** are told as a notification of kind `link.arrivals` – in the inbox, by push and by
  mail as the recipient chose – instead of as a mail into the mailbox, where the service `notifications` is on.
- **The server's crates take only the features of `kernoid-crypt` they use** (`default-features = false`): only
  kernoid-relay takes `spaces`, so a program taking kernoid-store, kernoid-auth or kernoid-accounts from crates.io no
  longer builds HPKE, ML-KEM or ML-DSA. `@kernoid/e2e` is built without `spaces` too.
- **kernoid-passport checks the claims of its own tokens through `kernoid_crypt::jose::jwt::check`**: service tokens
  and the ID token of `id_token_hint` with the instance's issuer and 60 seconds of leeway between the processes of one
  installation – a service token is accepted up to 60 seconds after `exp`, and a token whose `iat` or `nbf` lies more
  than 60 seconds ahead is refused. `id_token_hint` still ignores `exp` (OpenID Connect RP-Initiated Logout 1.0, 2):
  the claim is left out of what the check sees.
- **`kernoid-crypt` reads RSA public keys with kernoid-codec's `der`** (`jose` and `cose` take its feature `der`)
  instead of a reader of its own; aws-lc-rs's keys read as before.
- **`kernoid-proof` no longer re-exports kernoid-crypt's `pki`**: `der`, `time`, `Time`, `Certificate`, `Transport`
  and `TransportError` are taken from `kernoid_crypt::pki` (no program outside the crate used them).
- **kernoid-server's tests of mail, calendars and files take `required-features = ["data"]`**, so that
  `cargo clippy -p kernoid-server --no-default-features --all-targets` builds.

### Fixed

- **The relay under load:** a new roster record (protocol 2) or member record (protocol 1) opened its transaction
  before asking the pool – for the founder's login, the space and the signing device – for a second connection.
  Enough of them at once held every connection and waited for one more: the requests failed after the pool's 30
  seconds, PostgreSQL ended their transactions as idle, and every other request to the relay (records, new streams)
  failed with them. They now ask before the transaction. Writers of a space also take its row first – the roster,
  records, originals and removing a stream, with `FOR NO KEY UPDATE` – so that two of them no longer lock a space and
  one of its streams in opposite orders; records of one space get their positions one writer at a time. Nothing
  stored or on the wire changes. `kernoid-relay`'s test `many_writers_share_a_small_pool` sends 30 writers at once
  through a pool of two connections; `a_rotation_and_a_sealed_link_do_not_deadlock` holds a key rotation of a space
  and a link sealed into a person's inbox at the moment the old order deadlocked (PostgreSQL ended one of them).
- **DANE-TA with real chains** (`kernoid_crypt::pki::tls`): whether anchors on the Internet need BER was checked –
  75 certificates of 25 mail servers (10 with DANE-TA records, `2 0 1` and `2 1 1`; at 7 a record names a
  certificate of the chain sent) and the 148 roots of macOS read
  with kernoid-codec's strict DER, none refused for its encoding, every DANE-TA chain passes. Four real chains with
  their TLSA records are test data now (`kit/crypt/tests/data/dane`, CC0-1.0). Nothing changes.
- **Quoted-printable vCards with white space after a soft line break:** kernoid-pim joined a vCard 2.1/3.0 value's
  soft line break only when the `=` ended the line; spaces or tabs a transport added after it (RFC 2045, 6.7, rule 3:
  to be ignored) cut the value and dropped its next line. Such cards now read whole. kernoid-codec's decoders (and
  with them kernoid-mime and IMAP's `BINARY`) already ignored that white space – now tested, as is that the encoder
  never leaves white space at a line's end.

## [0.8.6] – 2026-12-19

For programs on kernoid's app kit, found by aktujo's bridge spike: `kernoid_bridge` resolves together with a program's
own crates and shares the kit's crates with it, and a program's app carries its own name and look. The server is
unchanged; no migration.

### Changed

- **`kernoid_bridge` for programs** (found by aktujo's bridge spike, RFC 0011, 4): its dependencies are minimum
  versions, as a library's (exact only `flutter_rust_bridge`), so that a program with newer requirements of its own
  resolves; it names the kit's crates by version, so that a program taking them from crates.io builds each once –
  kernoid builds against the kit's paths through `[patch.crates-io]`.

### Added

- **A program's name and look in kernoid's shell:** `runKernoidApp(…, brand: KBrand(…))` – title, tokens light and
  dark, word mark (`KBrandMark`); `KTokens` carries the fonts (`sans`, `mono`) and has `copyWith`.

## [0.8.5] – 2026-12-19

Logging in devices without a browser, Web Push while the web app is closed, and stored files scanned for malware. The
server takes migrations 0063 to 0065; nothing needs to be configured – Web Push works without a setting, the scan of
stored files with the module `clamav` switched on. The crates' API only grows.

### Added

- **Logging in devices** (RFC 8628): a program without a browser asks `/oauth/v2/device_authorization` for a code,
  the person enters it on any other device at `/login/device` – logged in there with a passkey, a password and a
  second factor, as the account needs – and allows the login, and the program gets its tokens (grant type
  `urn:ietf:params:oauth:grant-type:device_code`). Entering a code needs a session and is throttled per account
  (`POST /v1/device-requests`, GraphQL `enterUserCode`); the login is confirmed every time. Migration 0063. The SDK
  logs in this way with `oidc::begin_device` and `oidc::wait_device`, the terminal app with `--device` – without an
  app password, the login kept in the system's key store (`--forget-login`).
- **Web Push** (RFC 0007, 3): JMAP `PushSubscription/get` and `/set` (RFC 8620, 7.2) – verified with a
  `PushVerification`, at most 7 days, 50 per account. The worker sends a `StateChange` of the mail types a
  subscription wants, `EmailDelivery` when mail came into the inbox – encrypted for the device (RFC 8291) and signed
  with the instance's VAPID key (RFC 8292), whose public key the session names (capability
  `https://kernoid.dev/jmap/web-push`). The web app's notifications of new mail now come also while it is closed,
  through its service worker (`/app/push-worker.js`). Migration 0064.
- **Stored files scanned for malware** (module `clamav`): the worker scans files of tenants with the module – those
  never scanned first, then again every `rescan_days` (new setting, 30 by default). A file found with malware is no
  longer handed out or copied until a later scan finds it clean (`kernoid_files::Files::scan_stored`,
  `Scanner::rescan_days`). Migration 0065.

### Changed

- RFC 0012, 11: two open points settled – the check of an ML-KEM key in `kernoid_crypt::pq` is FIPS 203's modulus
  check (a test shows it), and a person's inbox gets a new generation with each generation of the person's key.

## [0.8.4] – 2026-12-19

A trash for drives (RFC 0005, 4), and presigned URLs in kernoid-blob, which plektaro asked for. The server takes
migration 0062, which gives every existing drive its trash; nothing else changes for those who run kernoid. The crates'
API grows; `NodeInfo` of kernoid-files has a new public field, `trashed_from` – code that builds one itself must
set it.

### Added

- **Presigned URLs** in kernoid-blob (feature `s3`), asked for by plektaro: `ObjectBlobs::presign_get` lets whoever
  has the URL download an original straight from S3, `ObjectBlobs::presign_put` upload one straight to its place –
  the signature fixes `x-amz-checksum-sha256` to the original's hash, so S3 refuses other bytes (`PresignedPut`: the
  URL and the headers to send). Query authentication of Signature Version 4, valid for at most seven days; other
  stores give none. Underneath: `Objects::presign_get` and `Objects::presign_put`, provided methods that give none
  unless the storage can.
- **A trash for drives** (RFC 0005, 4): every drive has a Trash now – new drives from their first use, existing ones
  from migration 0062 (`Trash (2)` where a folder took the name). Deleting into a trash – a drive's or an account's –
  needs only the right to delete the node; in the trash it keeps the rights of the folder it came from
  (`file_nodes.trashed_from`), so whoever could reach it there may look at it, take it back or destroy it, and nobody
  else sees it. The web app and the apps find the trash of each store already and move there.

### Fixed

- **Originals above 5 GiB in S3:** `S3Objects::copy` – with which `ObjectBlobs::put_reader` moves an upload from
  `incoming/` to its place – copies objects above 5 GiB in parts (`UploadPartCopy`, 1 GiB a part, four at a time),
  where S3's `CopyObject` refused them. Every copy asks for the object's length first.

## [0.8.3] – 2026-12-19

Signed events, checkpoints and heads ([RFC 0013](kpr/0013-signed-events.md)), which plektaro asked for, and
permissions of persons that can change (RFC 0012, 7), which aktujo asked for. Protocol 2 stays; roster records grow by
an optional member, which an older relay does not know – update the relay before devices use it. The server takes no
migration. The crates' API grows, but for `StreamBackend` – which only kernoid's own stores implement –, which asks for
`stream_events` instead of `stream_log`, and `Roster::device_at`/`person_key_author`, which give a `Device` instead
of a reference.

### Added

- **Signed events** (`kernoid_crypt::signed`): an event of `kernoid_log` signed on its own with a hybrid key (Ed25519
  and ML-DSA-65), `{"type": "signed", "event": …, "key": "sha256:…", "sig": …}`, verifiable in plain text with the
  signer's key – `Signed::sign`, `read`, `verify`, `to_canonical`, `device_of`.
- **Checkpoints and heads** (`kernoid_log::checkpoint`): the number of a log's events, the root of an RFC 9162 Merkle
  tree over their ids and the end of each device's chain; checking a log against one, inclusion proofs, and which
  devices a newer head shows to be withheld. Signed as events of kind `kernoid_checkpoint` or `kernoid_head`.
- **Signed events in streams:** `Streams::write_signed` and `Streams::signed_events`; a reader passes over a signed
  event whose signer is not the record's author (`StreamsReport::refused`).
- **Pruned logs** (`Log::prune`): a copy leaves out the events a checkpoint it trusts covers, keeps their identities
  and goes on from the ends of the chains the checkpoint names (`Log::base`, `Log::identities`, `Log::is_pruned`).
- **Permissions of persons** (RFC 0012, 7): a roster record's `set_permissions` gives a person permissions for all
  its devices, now and later – `Streams::set_permissions`, `Roster::person_permissions`, `RosterProblem::BeyondPerson`.
  Permissions can be taken back: the relay refuses at once, and records are checked at the position they name.
- **Heads in streams:** `Streams::write_head` writes this device's signed head into the stream it describes,
  `Streams::heads` reads the newest of each device, `Streams::behind` names the chains this device is behind on.

## [0.8.2] – 2026-12-17

Invitations to spaces of streams with permissions, which aktujo asked for. The server does not change: pulling the
image `ghcr.io/kernoid/kernoid:0.8.2` is enough, without a migration. The crates' API only grows.

### Added

- **Invitations with permissions:** `Streams::invite_with(space, new_person, permissions)` – the invited device gets
  those once the inviting device adds it (none: it reads), never more than the inviting device has; aktujo's wish. The
  protocol does not change. `Streams::invite` gives `write` as before, but a device that may not write now invites a
  reader instead of an invitation the roster refused.

## [0.8.1] – 2026-12-17

A fix of the relay that every installation with separate database roles needs. Upgrade by pulling the image
`ghcr.io/kernoid/kernoid:0.8.1`: `kernoid migrate` applies migration 0061. Nothing else changes, the API and the crates'
API included.

### Fixed

- **The relay took no records into streams where its runtime role does not own the schema** (the roles of
  `deploy/compose`, the Helm chart and the operator): since streams came (0.5.1) the role could not lock a stream's row
  nor count its bytes, and every record sent to a stream failed with 500 ("permission denied for table relay_streams").
  Migration 0061 gives it `UPDATE (bytes)` on `relay_streams`; `kernoid migrate` applies it. Found by aktujo against a
  real relay.
- **The web code's build tool:** Vite 8.3.7 for GHSA-p4f5-76q4-ffq7 – a flaw of its development server, which kernoid's
  builds use but never serve.

## [0.8.0] – 2026-12-16

What aktujo waits for next: spaces of streams that live on a device first – founded without a relay, published at one
later – and writing offline, sent when the relay is reached, sealed with each stream's newest generation then. The
protocol does not change: spaces of 0.7.0 go on. Upgrade by pulling the image `ghcr.io/kernoid/kernoid:0.8.0` (the Helm
chart and the crates follow the version): `kernoid migrate` adds the table of migration 0060 (`node_outbox`).

### Upgrading

- **The store of `kernoid-spaces` moves to schema version 3** (the outbox, `stream_outbox`) when it is opened; nothing
  in it changes. A store of 0.8.0 does not open in an app of 0.7.0.
- **Writing into a space of streams no longer fails offline:** `Streams::write`, `new_stream`, `share`, `link_below`,
  `put_original` (with a store of originals) and `purge` do their part on the device and put what goes to the relay into
  the outbox; an error means the relay refused it for good. Programs that showed "offline" on an error show
  `Streams::queued` instead. A relay out of reach is `SyncError::Unreachable` now, no longer `SyncError::Relay`.
- **`Streams::relay` returns an `Option`:** a space on the device alone has no relay. `StreamsReport` has new fields
  (`sent`, `rejected`, `queued`, `local`).

### Added

- **Spaces on a device first, and offline** (RFC 0012, 9; RFC 0010, 8): `Streams::found_local` founds a space of streams
  without a relay – the roster, the recovery code, the person's and the space stream – and `Streams::publish` brings it
  to a relay later (the roster in order, the space stream, then what was written; called again after a break, it goes
  on). What a device writes – events, streams, links, groups, originals, purges – is in its store at once and waits in
  an outbox in the clear; `sync` sends it first, once it has read the roster, sealed with each stream's newest
  generation then (renewed first when someone left meanwhile), so that nothing written offline is lost or readable by
  someone removed. The record made for an entry is kept and sent again as it is after a break: a lost answer leaves no
  second record. What the relay refuses for good is named in `StreamsReport::rejected`. `log()` and `original()` read
  on the device – with `Streams::with_blobs`, originals are kept in a store of originals too and sent through the
  outbox. Inviting, joining, adding and removing, recovering and renewing stay online. A server's node keeps its outbox
  in `node_outbox` (migration 0060), sealed under the node's key.
- **Nix:** the repository is a flake – the packages `kernoid`, `kernoid-web` and `kernoid-wasm` (built with the Rust of
  `rust-toolchain.toml`), the NixOS module `nixosModules.kernoid` (`services.kernoid`: PostgreSQL and Garage on the host,
  `kernoid migrate` before every start, secrets as systemd credentials, certificates of `security.acme`) and a NixOS test.
  `deploy/devenv` runs kernoid with devenv – on one's own machine with `devenv up`, on a NixOS server with devenv's
  machines. Based on the flake of kernoid/kernoid#1 by Ophelia G. Benn. (docs: NixOS and devenv)

## [0.7.0] – 2026-11-26

What aktujo waits for (its RFC 0012, 8): an app that starts without an account, a program's Rust in kernoid's one native
library, a server as one more node of a space, groups, and a relay without object storage – with the first fixes from a
reading of the streams' cryptography ahead of its review. Upgrade by pulling the image `ghcr.io/kernoid/kernoid:0.7.0`
(the Helm chart and the crates follow the version): `kernoid migrate` adds the tables of migration 0059 (`node_*`).

### Upgrading

- **Apps on the kit** depend on `kernoid_native` besides their features: `kernoid_bridge` no longer builds a native
  library. A program's app depends on a package like it for its own crate instead (RFC 0011, 4).
- **A space whose roster holds a person's key, seal or link written by a device that may not write it** no longer
  reads (section Changed). None are known; kernoid's own apps never wrote one.
- **kernoid-spaces without its default features** has no SQLite: name the feature `sqlite` (or `serialize`).
- **Spaces of streams – kernoid's vaults on spaces, and what programs keep in them – do not carry over.** The format
  of protocol 2 changed throughout (below, "Streams: what a device takes"): rosters, records, links, tokens and the
  signature of requests. Spaces made before 0.7.0 no longer read, apps and servers before 0.7.0 no longer talk to
  newer ones, invitations and recovery codes made before are void. Found the spaces again – a vault on a space is
  made anew and filled again; vaults of the OpenPGP kind (RFC 0006) and everything else are untouched.

### Added

- **An app without an account** (RFC 0011, 3): a feature of the app kit that works on the device alone says so with
  `KFeature.onDevice` and gives a page and a session without an account (`pageOnDevice`, `startOnDevice`). An app
  with such a feature starts at its home before anyone signs in and offers the login in its side bar; signing in
  starts the home again with the account. kernoid's own app, whose features all need an account, starts at the login
  as before.
- **A program's Rust in kernoid's library** (RFC 0011, 4): a program's crate on `kernoid_bridge` is its app's one
  native library; it registers a `kernoid_bridge::program::Program` through `kernoid_programs`, and its Dart code
  calls it with `programCall`/`programWatch` (or `Kernoid.programCall`/`programWatch` for the signed-in account),
  bytes in and out. `runKernoidApp(library: …)` loads such a library (`loadKernoid`).
- **A server as one more node of a space** (RFC 0010, 8): `kernoid-relay` with its new feature `node` keeps a node's spaces of streams
  in PostgreSQL (migration 0059, `node_*`), so that a program's server founds, joins, follows and writes like a device
  (`Streams<Node>`), with no SQLite in its build. Its seed, the keys of streams and the events it reads are sealed
  under the node's key. `kernoid-spaces` keeps its engine apart from its store: the trait `StreamBackend`, with
  SQLite (`Store`) behind the feature `sqlite`, on by default.
- **Groups** (RFC 0012, 7): a group is a stream of the foundation that names its members in an event of kind
  `kernoid_audience`; streams shown to it are linked below it. Taking a person out renews the group and makes every
  stream below it get a new key before its next write, on every device that reads the group – what is written from
  then on, the person cannot read. `kernoid-spaces`: `new_group`, `show_to_group`, `add_to_group`,
  `remove_from_group`, `audience`; a stream with an audience is linked to all of it when renewed.
- **A relay without object storage:** `[blob] kind = "database"` is allowed with the relay too – only mail and files
  need object storage – so that a small relay keeps its large envelopes in PostgreSQL; `deploy/compose/relay.yaml`
  runs a relay and nothing else with PostgreSQL alone.

### Changed

- **Streams: who writes what of a person** (RFC 0012, 7 and 11), from a first reading of `kernoid_crypt::stream` and
  `pq` ahead of their review: the roster takes a person's key only from a device of that person, the device adding the
  person, or – after removing one of its devices – a device with `members`; seals and links of the space stream are
  never replaced, and a link names the person's current key. Before, any device of a space could rotate another
  person's key to a seed of its own, or lock a person out of the space stream. A device checks a seed against the
  published receiving key; the relay lets only a person's own devices make the person's stream, the only inbox.
  Spaces whose roster holds such records from before no longer read – none are known.
- **Streams: what a device takes** (RFC 0012, 5, 7, 8 and 11), from a second reading of `kernoid_crypt::stream`, how
  `kernoid-spaces` and the relay use it, and groups. All of it reaches back to 0.5.1:
  - A relay could hand a device that joined or recovered a roster of its own making, and read what the device wrote
    then. Invitations name the roster's first record; a recovery code's device carries the code's proof of it.
  - A person invited to a space could give its device `members` and `purge` in its request. Invited devices get
    `write`.
  - Any device with `write` could seal a link with a key of its own into a person's stream and lock the person out
    of that stream for good – or, with the relay's help, have the person write under that key. A link's key is taken
    only when the stream's generation records lead back to the key held, or the relay keeps the stream under it.
  - One record that did not open – any device with `write` could send one – stopped every reader's synchronisation
    for good. Such records are passed over and counted (`StreamsReport::refused`).
  - Any device with `write` could make a generation of the space stream with links that open nothing, after which
    nobody opened any generation of it. Keys are read link by link; the next writer makes a generation past the
    broken one (`SpaceLinks::previous_generation`), which the relay takes from who made it in the roster.
  - The write token of an older generation still wrote: a person taken out of a group went on writing into it – also
    an audience naming itself again. The relay asks for the latest generation's token, devices take no record of a
    generation that had ended, and an audience only from one of the group's members.
  - Records were checked against their author as last added: now as the roster was at the position they name, with
    `write`.
  - After a device with `members` removed another person's device – and so made that person's next key – the
    person's devices move on to a key of their own.
  - Requests to the relay were signed without their body and tokens.
  - New: `Streams::remove_devices`, `Roster::added_by` – the devices a device added go with it when it is removed
    because it fell into other hands.
  - The format, made what RFC 0012 says: a record names the record its author wrote before it, so a reader sees one
    left out (`StreamsReport::missing`), and its identity covers its header; the key that seals is derived from a
    stream's key, apart from its tokens; a link is of one space; a generation of the space stream names its read
    token's hash, which persons and the relay hold its key to; persons' streams are made by the relay from the
    roster, by nobody else; the roster is read by the space's devices and by a device that asked to join; a server's
    node says that it is one (`Streams::as_server`); seeds and keys are wiped from memory when dropped. The relay
    keeps the rosters it checked instead of checking each again for every request.
- **Security fixes:** `url` 2.5.9 (RUSTSEC-2026-0592) everywhere, `kube` 4.2.1 in the operator (RUSTSEC-2026-0600 –
  the operator uses rustls, not the affected OpenSSL connector).

- **`kernoid_bridge` is no plugin any more:** it holds the crate and the generated Dart code; the new package
  `kernoid_native` (cargokit and the platform folders) builds the crate into kernoid's app, still as the library
  `kernoid_bridge`. An app on the kit depends on `kernoid_native` besides its features (RFC 0011, 4); a program's app
  has a package like it for its own crate instead.

## [0.6.0] – 2026-11-20

kernoid is its own code now: everything taken over from Stalwart, and the libraries that read calendars, contacts, mail,
Sieve, SAML signatures, passkeys, LDAP, ACME, certificates and S3, are replaced by kernoid's own, written from the RFCs
and specifications – no OpenSSL and no chrono any more, every crate `AGPL-3.0-or-later` (the kit MIT). The server's
crates are on crates.io from this release, so that other programs build kernoid's identity in (RFC 0009). Upgrade by
pulling the image `ghcr.io/kernoid/kernoid:0.6.0` (the Helm chart and the crates follow the version): no migration;
read the **Upgrading** notes below – some answers change (Authentication-Results, Sieve capabilities, metrics,
SAML from AD FS with CBC encryption).

### Added

- **`kernoid-pim`** (`kit/pim`, MIT, a crate of the kit): kernoid's own library of calendars and contacts, written
  from the RFCs – iCalendar with every part of recurrence rules, overrides and time zones (IANA, prefixed and Windows
  names, a calendar's own `VTIMEZONE`), vCard 4.0, 3.0 and 2.1 (quoted-printable), JSCalendar and JSContact with the
  conversions both ways, JMAP patches. What it does not understand goes back out unchanged (`iCalProps`,
  `iCalComponents`, `vCardProps`).
- **The server's crates go to crates.io** with each release, so that other programs build kernoid in – identity
  alone with `kernoid-server` and `default-features = false` (RFC 0009, 3): every crate of `crates/`, the terminal
  app (`kernoid-tui`) and the operator (`kernoid-operator`). Each crate with queries carries those of its library in
  its own `.sqlx` (`scripts/sqlx-crates.sh`, checked in CI).
- **`kernoid-web`** (`crates/kernoid-web`): the login UI and the web app, built, as tables of files – in place of
  kernoid-server's build script. In the repository it takes `web/login/dist` and `web/app/dist` as before; its package
  on crates.io carries a copy without source maps (`scripts/web-crate.sh`).
- **`kernoid-mime`** (`kit/mime`, MIT, a crate of the kit): kernoid's own library of Internet mail, written from the
  RFCs – messages with the byte ranges of every part, header fields in their forms (encoded words, addresses and
  groups, dates, message ids), RFC 2231 parameters, transfer encodings, charsets (encoding_rs and UTF-7), what a reader
  shows (RFC 8621, 4.1.4), base subjects, and messages written.

### Changed

- **SAML's XML signatures and encryption are kernoid's own** (`crates/kernoid-oidc/src/saml/`, AGPL-3.0-or-later),
  written from W3C XML Signature 1.1, Exclusive XML Canonicalization 1.0, XML Encryption 1.1 and SAML 2.0; they
  replace bergshamra (and with it uppsala, tsp-ltv and chrono in the server's lock file). The profile is strict:
  exactly one enveloped signature per signed element, referencing that element; Exclusive XML Canonicalization;
  SHA-256 or more; RSA (2048 bits or more) or ECDSA; keys only from the configured certificates; no DTDs, entities or
  processing instructions; every signature present must verify. **Upgrading:** a provider that signs with SHA-1, with
  an RSA key below 2048 bits, with other transforms than enveloped-signature and Exclusive XML Canonicalization, or
  that encrypts with AES-CBC without signing the whole Response (AD FS signs only the Assertion by default – set
  `SamlResponseSignature` to `MessageAndAssertion`, or encrypt with AES-GCM) is refused – check the providers'
  settings before upgrading.
- **Sieve has kernoid's own interpreter** (`crates/kernoid-sieve`, AGPL-3.0-or-later), written from the RFCs; it
  replaces Stalwart's sieve-rs, which used unsafe code. A script that does not compile is refused with the line and
  column of the error; a run is bounded in work, actions, redirects and variables. Capabilities: `fileinto`,
  `envelope`, `encoded-character`, `reject`, `ereject`, `imap4flags`, `variables`, `vacation`, `vacation-seconds`,
  `relational`, `comparator-i;ascii-numeric`, `body`, `copy`, `date`, `index`, `mailbox`, `subaddress`, `enotify`,
  `duplicate`. **Upgrading:** a stored script that requires anything else – `regex`, `editheader`, `include`,
  `environment`, `ihave` and others sieve-rs took – no longer compiles, and then every message is kept in the inbox;
  check scripts with `kernoid mail sieve put`. Vacation replies remember senders under new keys, so a sender answered
  just before the upgrade may be answered once more.
- The SMTP session, the handling of received messages, the SMTP client of the queue, DANE, MTA-STS and threading are
  kernoid's own code now (`AGPL-3.0-or-later`), written from the RFCs; replies and stored messages stay as they were.
- **Mail authentication and SMTP parsing are kernoid's own** (`kernoid_smtp::auth`, `kernoid_smtp::proto`, written
  from the RFCs): SPF (RFC 7208, with macros and the limits of ten lookups and two void lookups), DKIM verifying and
  signing (RFC 6376, RSA-SHA256 and Ed25519-SHA256 of RFC 8463), DMARC (RFC 7489, organizational domains by the DNS
  tree walk of DMARCbis), ARC (RFC 8617), iprev, and SMTP commands, `DATA`/`BDAT` and replies; they replace Stalwart's
  mail-auth and smtp-proto, which are gone from the lock file. DKIM keys, selectors and their rotation are unchanged.
  What changes: `Authentication-Results` has one result per line, with `header.a` and the first eight characters of
  `header.b` for DKIM, `arc.chain` for ARC and reasons in comments; `rsa-sha1` signatures give `dkim=policy` (RFC
  8301); DMARC honours `np=` for domains that do not exist and `t=y`, and `pct` below 100 counts as testing (the
  policy one step milder); a message's end after `DATA` is only `CRLF . CRLF` (no bare LF, against SMTP smuggling).
  `kernoid_smtp::Dns` is kernoid's own type now (caches of TXT strings, MX, PTR and addresses); the DNS crate is
  hickory-resolver as before.
  mail-auth is at 0.15.1.
- **Mail is read and written with `kernoid-mime`** in place of Stalwart Labs' mail-parser (1.0 in the server, 0.11 in
  `kernoid-e2e`) and mail-builder 2.0 – import and delivery, IMAP `FETCH` and `SEARCH`, JMAP `Email/*` and blobs,
  Sieve, bounces, vacation replies, invitations, the notices of upload links, and the apps' reading of decrypted
  mail. What kernoid stored stays valid: part blob ids keep their numbers, `ENVELOPE` and `BODYSTRUCTURE` are written
  as before (the tests that pinned them pass unchanged). Edge cases may answer differently: words without `@` in an
  address field are a name, not an address; JMAP's `header:…:asText`, `asAddresses`, `asMessageIds` and `asURLs` read
  any field in the form asked for (before, fields of another kind gave `null`); a text part whose charset label is
  wrong but whose bytes are UTF-8 is read as UTF-8; the base subject takes off the reply and forward markers of other
  languages (`AW:`, `WG:`, `SV:` …) from kernoid-mime's own list, so a reply's thread may differ where the lists
  differ (OPEN: not compared with mail-parser's list, which kernoid did not read). The apps' `compose::parse` gives `html` only
  for an HTML part (no HTML made from plain text), and `sentAt` in UTC.
- The server and the SDK read and write iCalendar and vCard with `kernoid-pim` instead of calcard and jmap-tools
  (Stalwart's, `AGPL-3.0-only`, removed); scheduling (iTIP) and the filters of CalDAV and CardDAV queries are kernoid's
  own now, no longer derived from Stalwart's. The SDK drops calcard 0.3.14 – `kernoid-client`'s API is unchanged.
- The SDK shows HTML mail as text with its own converter (`kernoid_client::html`, MIT, written from the HTML
  standard) in place of html2text: blocks become lines, lists keep their markers, quotations are quoted with `>`,
  links read `text <url>`, scripts, styles and the head are dropped, and the work stays linear on hostile input.
- The kit has one HTTP stack: `kernoid-spaces` (feature `native`, and with it `kernoid-vault`) reaches relays through
  reqwest, the SDK's client, on a small runtime of the transport's own, in place of ureq – rustls on AWS-LC with
  post-quantum key exchange preferred, the system's trust store, as before. The `Transport` trait is unchanged.
- The terminal app talks to the system in its own code (`tui/src/system.rs`) in place of keyring, rpassword and
  directories: the vaults' key stays in the Keychain (macOS, through security-framework), the Credential Manager
  (Windows) or the Secret Service, which it now reaches through kernoid's own D-Bus client (`tui/src/dbus.rs`, no
  libdbus, no zbus); the password prompt turns the terminal's echo off itself; the download directory follows
  `XDG_DOWNLOAD_DIR`. **Upgrading:** on macOS the key is read where it was. On Linux and Windows the entry is looked up
  under the names written down in `docs/tui.md`; if an earlier version kept it under other ones, the app makes a new key
  and the vaults' store on that computer is fetched again from the relay.
- **Fewer libraries in the server**, each replaced by kernoid's own code written from the specification: the ACME
  client (RFC 8555; accounts stored before keep working), certificates and certificate requests
  (`kernoid_identity::certificate`, in place of rcgen; stored SAML keys stay readable), OTLP traces (in place of
  opentelemetry and tracing-opentelemetry; `log.otlp_endpoint` as before, `OTEL_RESOURCE_ATTRIBUTES` is read), the
  Prometheus metrics (in place of metrics-exporter-prometheus), the TOTP QR codes (in place of qrcode; the same
  symbols), the embedded web builds (a build script in place of rust-embed) and the password prompt (in place of
  rpassword). **Upgrading:** `kernoid_http_request_duration_seconds` is a histogram now (buckets from 5 ms to 10 s),
  no longer a summary with quantiles – queries on `quantile` become `histogram_quantile(…, rate(…_bucket[…]))`.
  Debug builds embed the web builds too (they no longer read `web/*/dist` at run time; `http.login_ui` and
  `http.web_app` still serve a directory).
- JSCalendar as JMAP shows it: participants' ids come from their addresses (the same in a series and its overrides),
  overrides are written back as whole components, a zone only a calendar defines is shown in UTC.
- **Object storage through kernoid's own S3 client** (`kernoid_blob::objects`, MIT, in the kit) in place of the crate
  object_store: requests signed with AWS Signature Version 4, ranges, multipart uploads, rustls on AWS-LC with
  post-quantum key exchange preferred. Nothing to change in the configuration, and objects stay where they are; AWS
  buckets are now reached by their own host (`<bucket>.s3.<region>.amazonaws.com`, by path if the name has a dot),
  self-hosted storage by path as before. An endpoint over plain HTTP without `allow_http` is refused at start.
  `kernoid-blob`: `ObjectBlobs::new` takes an `Arc<dyn Objects>` (`MemoryObjects`, `S3Objects`) – no more
  `object_store` re-export.
- **Passkeys verified by kernoid itself** (W3C WebAuthn Level 3: client and authenticator data, COSE keys ES256,
  EdDSA/Ed25519 and RS256, signatures through aws-lc-rs, a CBOR decoder of its own) in place of webauthn-rs – so no
  OpenSSL any more: building needs neither `pkg-config` nor `libssl-dev`. Passkeys registered before keep working and
  are written in kernoid's form at their next use; a ceremony started before the upgrade (five minutes at most) has to
  be started again. Registration now prefers a discoverable passkey (`residentKey: preferred`) and offers EdDSA.
- **LDAP messages read and written by kernoid itself** (`kernoid_ldap::proto`, BER as RFC 4511 has it) in place of
  ldap3_proto; the directory answers as before (checked with OpenLDAP's `ldapsearch`, `ldapwhoami`, `ldapdelete`).

## [0.5.1] – 2026-11-20

kernoid becomes the core of a suite of building blocks ([RFC 0008](kpr/0008-suite-and-building-blocks.md)–0011): an
installation runs only the services it wants, down to identity alone or a relay alone; other programs log in with
kernoid or build its identity in; the foundation of end-to-end encrypted spaces – aktujo's core – is kernoid's, with a
relay; and the parts apps use are one kit under MIT, Flutter packages included. Upgrade by pulling the image
`ghcr.io/kernoid/kernoid:0.5.1` (the Helm chart and the crates follow the version): migrations 0052 to 0058 add tables,
columns and a function, and installations that keep mail, calendars and files change nothing in their configuration. The web
SDK, login UI and web app are AGPL now (below). Apps on the kit take its crates 0.5.1; kernoid's app takes the kit's
Flutter packages from this release.

0.5.0 was never tagged: crates of the foundation went to crates.io as 0.5.0 before the release, and two of them were
merged afterwards (see Changed). This release carries everything meant for 0.5.0 and what came after.

### Added

- **Services** (`[services]`: `mail`, `calendars`, `files`, all on by default): a service that is off serves no routes
  (JMAP's capabilities, REST and GraphQL operations, CalDAV/CardDAV, WebDAV, mail programs' autoconfiguration, the
  Web Key Directory), runs no background work and is hidden in the web app; `[smtp]` and `[imap]` need `mail`.
  Calendars and contacts may run without mail. `GET /v1/services` says what an installation runs.
- **Identity alone without object storage:** `[blob] kind = "database"` keeps objects – pictures of accounts – in
  PostgreSQL (`blob_objects`, sealed like every object, up to 4 MiB each), for installations without mail and files.
- **kernoid-auth** (AGPL, on crates.io): other programs' servers log in with kernoid – or any OpenID provider – with
  PKCE, keep sessions of their own, check access tokens and take back-channel logout; routes and an extractor for axum
  ([Building on kernoid](https://kernoid.dev/building-on-kernoid/)). The client of external identity providers kernoid
  uses for its tenants is the same code now.
- **kernoid built in:** `kernoid_server::embedded` starts kernoid's identity in another program's process; the
  program's routes join kernoid's, `Session` says who is logged in. `kernoid-server` has the features `mail`,
  `calendars` and `files` (on by default) – without them, nothing of those is compiled in. `database.schema` puts
  kernoid's tables into a schema of their own (migration 0053 grants its use).
- **The foundation** ([RFC 0010](kpr/0010-foundation.md)): aktujo's core – originals by their hash, the event log of a
  space, the keys of its members, a device's spaces in SQLite, the replica – as `kernoid-base`, `-blob`, `-log`,
  `-crypt` and `-spaces` in the kit (MIT, on crates.io), for kernoid, aktujo, notenwart and spezado.
- **The relay** (`[services] relay = true`, migration 0054): kernoid keeps end-to-end encrypted spaces below
  `/relay/<program>/v1/` – it checks signatures and member lists, never content; envelopes larger than 64 KiB go to
  object storage. Spaces are founded by accounts (their token in `kernoid-session`) or, on a relay open for a tenant
  (`relay.open_for_tenant`), by anyone; `relay.domains` names the programs. A tenant's spaces in REST
  (`/v1/relay/spaces`), GraphQL and the CLI (`kernoid relay`).
- The claim `urn:kernoid:tenant` – the account's tenant – in ID tokens, JWT access tokens and userinfo answers.
- **The app kit** ([RFC 0011](kpr/0011-app-kit.md)): kernoid's apps as Flutter packages in `kit/flutter/` (MIT) –
  `kernoid_shell` (the frame, `KFeature`, `runKernoidApp`), `kernoid_mail`, `kernoid_calendar`, `kernoid_contacts`,
  `kernoid_files`, `kernoid_ui`, `kernoid_l10n` and `kernoid_bridge` (the Rust side, on the kit's SDK by path). An app
  shows the features its server offers. kernoid/apps is the app around them.
- RFCs 0008 (the suite: building blocks, services, licences), 0009 (kernoid's identity in other servers), 0010 (the
  foundation of end-to-end encrypted spaces) and 0011 (the app kit).
- **Relay quota** per tenant (`tenant.relay_quota_set`, migration 0055): REST `/v1/relay/quota`, GraphQL `relayQuota`
  and `setRelayQuota`, `kernoid relay quota`; an envelope beyond it is refused.
- **Mail without the service mail:** `[mail.notification_relay]` sends kernoid's own messages (registration codes)
  through the operator's relay where kernoid keeps no mail – identity alone can register people by email. The SMTP
  client is `kernoid_smtp::client`; identity alone takes `kernoid-smtp` without its feature `server`.
- **Services per tenant** (RFC 0008, 4; `tenant.service_switched`, migration 0056): the operator switches mail,
  calendars, files or the relay off for one tenant – REST `/v1/tenant/services`, GraphQL `tenantServices` and
  `setTenantService`, `kernoid tenant service`. Its accounts no longer see it; nothing is removed.
- **A built-in identity taken over** by a kernoid of its own: the steps in "Building on kernoid", checked by
  `scripts/profile-check.sh` (RFC 0009, 7).
- **Strings per feature package:** `kernoid_mail`, `_calendar`, `_contacts` and `_files` keep their own (`l.mailText.…`);
  `kernoid_l10n` only those they share. Features of other programs give the shell their delegates
  (`KFeature.localizationsDelegates`).
- **Post-quantum hybrid keys** for the foundation (`kernoid_crypt::pq`, RFC 0010, 6): X-Wing (ML-KEM-768 + X25519)
  to seal to, Ed25519 + ML-DSA-65 to sign, both from one seed; X-Wing checked against the draft's test vectors.
- **Streams** (RFC 0012): spaces as many logs joined by a tree of hybrid post-quantum keys – `kernoid_crypt::stream`
  (roster, person keys, stream keys per generation, records, read and write tokens), the relay's protocol 2 below
  `/relay/<scheme>/v2/` (migration 0057), `kernoid_spaces::store::streams` (schema version 2) and
  `kernoid_spaces::streams::Streams` (found, invite, join, follow, write, share, renew when due, originals in parts,
  remove devices and persons, recover, purge). Protocol 1 stays beside it.
- **Vaults on spaces** (RFC 0010, 5): a new vault is a space of the relay's protocol 2, kept end to end through streams
  – `kernoid_client::e2e::Vaults` (make, enter with the account's recovery code of it, directories and files as streams,
  move, rename, versions, trash, share, remove members, move an OpenPGP vault onto a space). The file store keeps only
  its directory, naming the space (`kernoid:space`, migration 0058); destroyed, the worker removes the space. The JMAP
  session names the relay (`https://kernoid.dev/jmap/space-vaults`). The replica adds persons with a recovery code
  (`Streams::add_person`) and links a stream below another (`link_below`).
- **Vaults on spaces in the web app:** the crate `kernoid-vault` (MIT) holds the vaults' model for the SDK and, as
  WebAssembly (`@kernoid/vault`, `kit/vault/scripts/build-wasm.sh`), for the web app – in a worker, SQLite in memory
  kept in IndexedDB. New vaults are made there, OpenPGP vaults can be moved onto a space, sharing makes members. The
  replica reaches relays through a `Transport` (ureq natively, feature `native`), the store can be kept as bytes
  (`kernoid-spaces`, feature `serialize`), and the relay takes the web app's session cookie of a founder.
- **Vaults on spaces everywhere:** the file sync keeps them in step (`Folder::sync_all`; state version 2), the terminal
  app opens them (folders, saving decrypted, uploads, new folders, renaming, deleting into the vault's trash), and
  every app renames them. Sharing follows the level of each share (`kernoid_vault::set_members`: read, edit, full) –
  a member at another level comes in again with a new code, their devices forget the vault and come in by themselves
  (`Streams::forget`). A device without `write` makes its own person's stream at the relay.
- **Vaults on spaces, rounded off:** a grant changed elsewhere reaches the members when someone who may share opens the
  vault (`Vaults::reconcile`); groups make their members members (principals carry `kernoid:members`); readers are
  offered nothing to change; the file sync moves a vault's folder; a device keeps its vaults sealed
  (`kernoid_vault::sealed`, XChaCha20-Poly1305, the key in the apps' secure storage or the terminal app's keyring; in
  the browser AES-GCM with a non-extractable key); Finder, Android's Files and Explorer show and change what is in
  vaults on spaces – each shell a device of its own, handed a sealed store and the codes with its login.

### Changed

- **The kit:** the Rust SDK, kernoid-e2e and kernoid-sync move from `apps/` to `kit/`, one Cargo workspace under MIT
  with one lock file; CI checks that nothing in it is under another licence or reaches a server crate. The terminal
  app moves to `tui/`.
- **Licence:** the web SDK, the login UI and the web app (`web/`) are AGPL-3.0-or-later now, like the server – no app
  under MIT uses them (RFC 0008, 6). A web app under another licence logs in with any OpenID Connect library.
- **JMAP:** an account's mail and its calendars and contacts are separate in the session (`Caller::calendars`), so
  that each follows its service.
- **Crate names are `kernoid-` and one word:** `kernoid-replica` and `kernoid-space-store` are one crate,
  `kernoid-spaces` (the store is `kernoid_spaces::store`); the SMTP client is `kernoid_smtp::client` – identity alone
  takes `kernoid-smtp` without its feature `server`. `kernoid-replica` and `kernoid-space-store` 0.5.0 stay on
  crates.io, yanked.
- **The relay follows files:** `[services] relay` is on wherever files are unless set – vaults live there. An account
  that founds a space on an open relay is recorded as its founder.
- **The replica talks TLS with rustls on AWS-LC**, post-quantum key exchange preferred and the system's trust store –
  no longer ring and webpki-roots.
- **kernoid-auth:** sessions in PostgreSQL (`PgSessions`, feature `postgres`, on by default) – a table in the program's
  database with migrations of their own; ids stored only as hashes.

## [0.4.0] – 2026-11-19

Dates and times move from chrono, which is no longer maintained, to Jiff 1.0. No migration and no change to the
configuration; times in the APIs stay RFC 3339 and change only in how UTC is written (below). Upgrade by pulling the
image `ghcr.io/kernoid/kernoid:0.4.0` (the Helm chart and the crates follow the version). The Rust SDK changes its API –
hence 0.4 –: apps that use it take kernoid-client and kernoid-sync 0.4.0 and Jiff's types.

### Changed

- Dates and times with [Jiff](https://github.com/BurntSushi/jiff) 1.0 in place of chrono and chrono-tz, which are no
  longer maintained (RUSTSEC-2026-0543, RUSTSEC-2026-0555) – in the server, the Rust SDK, kernoid-sync and the terminal
  app. Times in the APIs stay RFC 3339 in UTC; where one was written with `+00:00` (GraphQL's `DateTime`, SCIM's
  `meta.lastModified`), it is now written with `Z`.
- **Rust SDK, breaking:** `calendars::Event::starts` and `ends`, and the window of `calendars::instances`, are
  `jiff::Timestamp`; `calendars::EventForm` (`start`, `end`, `was`) and `mail::Vacation` (`from`, `until`) hold
  `jiff::civil::DateTime` – before, chrono's types. Apps on the SDK change with it.

## [0.3.1] – 2026-11-14

A security fix for kernoid-sync, and Stalwart's Sieve interpreter and libraries taken over from its v1.1.0 with the
mail parser they need. No migration and no change to the configuration; the API changes only where noted below
(`hasAttachment`, IMAP `BINARY`). Upgrade by pulling the image `ghcr.io/kernoid/kernoid:0.3.1` (the Helm chart and
the crates follow the version); apps that use the Rust SDK should take kernoid-sync 0.3.1.

### Changed

- Stalwart's Sieve interpreter, calcard and jmap-tools taken over again, now from Stalwart v1.1.0 (before: sieve-rs
  1.0.2 from crates.io, calcard and jmap-tools 1.0.1), and the server reads mail with mail-parser 1.0 and writes it
  with mail-builder 2.0. mail-parser 1.0 is a rewrite with fixes kernoid sees: MIME boundaries are no longer matched
  inside a line (which cut body parts short), inline images of `multipart/related` are no longer binary attachments,
  and header names with whitespace inside are no longer read as the known field – kernoid now sees the same From and
  Subject as DKIM and DMARC do.
- `hasAttachment` (JMAP, and the summary kept of new mail) follows RFC 8621: inline media shown in the body no longer
  count as attachments. The summary of mail stored before keeps its value.
- IMAP `BINARY[…]` returns a text part without its transfer encoding, in its own charset, as RFC 3516 defines it;
  before, text came converted to UTF-8.
- `BODY[HEADER.FIELDS …]` and `headers` (JMAP) give header names as the message spells them.

### Security

- kernoid-sync builds SQLite 3.54.1 (rusqlite 0.41.1, libsqlite3-sys 0.39.1) instead of 3.53.2, which could return
  uninitialised memory when it opened a database with a crafted `-wal` file beside it (RUSTSEC-2026-0459,
  CVE-2026-119375). kernoid-sync opens only its own state database, kept outside the synced folder.

## [0.3.0] – 2026-11-04

The file sync of kernoid's apps grows up: `kernoid-sync` keeps moves as moves, goes on with transfers that broke off,
keeps vaults in step and knows the file systems' rules for names – the apps keep folders of a computer in step with it
and bring the stores into Finder, Android's Files and Explorer. The server is unchanged but for the web app, which no
longer shows a vault's encrypted size – no migration, no change to the API or the configuration; upgrade by pulling the
image `ghcr.io/kernoid/kernoid:0.3.0` (the Helm chart and the crates follow the version). For those who build on the
Rust SDK: new public fields of `kernoid_sync::Report` and `plan::Remote`/`Local`, and kernoid-sync's state database is
upgraded when it is opened.

### Added

- kernoid-sync keeps moves as moves – on the server (a node's id at another path) and in the folder (a file's inode
  at another path) –, goes on with downloads that broke off (HTTP ranges) and sends files over 8 MiB in pieces joined
  on the server (`Blob/upload`), not sending again the pieces already there; keeps vaults in step with the account's
  key (`Folder::sync_with`) and leaves a vault whose key is not at hand as it is; and leaves out names the folder's
  file system cannot hold (`Names`: Windows' rules, names that differ only in case). Its state database is upgraded on
  opening, and is shared behind a lock, so that a round runs on any thread of a runtime (an app's). New public fields of
  `Report` (`moved`, `locked`) and of `plan::Remote`/`Local` (`vault`, `file`).
- The Rust SDK: `Client::download_from` (from a byte on, an HTTP range) and `Client::join` (uploads joined into one
  blob, RFC 9404); for vaults `E2e::open_name`, `name_in`, `seal_content`, `open_content`, `move_in` and
  `make_directory_in` (which returns the new directory's id).

### Fixed

- The web app showed the size of a vault's encrypted content as the file's size; it shows none there now.

## [0.2.3] – 2026-11-04

A patch release for kernoid's apps: the Rust SDK opens vaults, so the apps read and write end-to-end encrypted folders
as the web app does. The server is unchanged – no migration, no change to the API or the configuration; the image
`ghcr.io/kernoid/kernoid:0.2.3` follows the version, as do the Helm chart and the crates.

### Added

- The Rust SDK opens vaults (RFC 0006, 6) as the web app does: `E2e::create_vault`, `create_directory_in`,
  `upload_into` (encrypted to the vault's key, signed with the account's), `download_from`/`save_from` (decrypted
  here), `rename_in`, `open_names` (real names where the vault's key is at hand, `FileNode::locked` elsewhere) and
  `give_vault_keys` after sharing; `FileNode` carries `vault`, `vault_key` and `encrypted_name`, and `Policy` the
  tenant's rule for `vaults`. New public fields of `FileNode` and `Policy`: code that builds them field by field needs
  the new ones.

## [0.2.2] – 2026-10-31

A patch release for kernoid's apps: the Rust SDK manages mail folders, and the apps' login now changes the account's
name, picture, language and mail settings without a browser. No migration and no change to the configuration; the API
only accepts more (the apps' access token on four settings) – upgrade by pulling the image
`ghcr.io/kernoid/kernoid:0.2.2` (the Helm chart and the crates follow the version).

### Added

- The Rust SDK manages mail folders: `mail::create_mailbox`, `rename_mailbox`, `move_mailbox`, `destroy_mailbox`
  (with or without its emails) and `empty_mailbox`.
- kernoid's apps change the account's everyday settings themselves: an access token with the scope `urn:kernoid:data`
  now also reaches its name, picture, language and mail settings (`PATCH /v1/account`, `/v1/account/avatar`,
  `/v1/account/language`, `/v1/account/mail-settings`, `/v1/avatars`) – never the password, second factors, passkeys,
  app passwords or sessions, and app passwords none of them (RFC 0001). The Rust SDK has them in `account`.

## [0.2.1] – 2026-10-31

A patch release, chiefly for the Rust SDK: kernoid's apps forward the attachments of end-to-end encrypted mail with
it. Two libraries of Stalwart Labs left crates.io for Stalwart's repository; kernoid now carries them itself. No
migration, no change to the API or the configuration – upgrade by pulling the image `ghcr.io/kernoid/kernoid:0.2.1`
(the Helm chart and the crates follow the version).

### Added

- The Rust SDK forwards the attachments of an end-to-end encrypted email: `Email::decrypted_attachments` holds them in
  memory, `E2e::send_with`/`keep_with` put them inside the encrypted message, and `mail::attach_bytes` uploads one for
  a message that does not go encrypted – never written to disk decrypted.

### Changed

- calcard, the library for iCalendar, vCard, JSCalendar and JSContact, moved into Stalwart's repository after 0.3.14;
  kernoid takes over its v1.0.1 (`crates/calcard`, `crates/jmap-tools`, `AGPL-3.0-only`). Recurrences with a start in
  UTC keep their time without a workaround, and `CONFERENCE` is written with `VALUE=URI` (RFC 7986).
- sieve-rs, the Sieve interpreter, was withdrawn from crates.io when it moved into Stalwart's repository; kernoid
  takes over the 1.0.2 it used (`crates/sieve`, `AGPL-3.0-only`), unchanged.

## [0.2.0] – 2026-10-30

The core completed, still a pre-release. Files gain public links and drop boxes, uploads in pieces, versions shared
across stores and search in their content; mail gains SRS, sending as a group, IMAP `SORT`/`THREAD`/`QUOTA`, OAuth for
mail programs and the vacation response; kernoid answers LDAP for older software. End-to-end encryption (RFC 0006)
comes to mail, vaults and encrypted calendars and address books – in the web app and the terminal app –, with
post-quantum keys and TLS. The first modules: virus scanning (ClamAV) and video calls (Jitsi). Kubernetes gets an
operator with a Helm chart, and the image runs on `linux/arm64` too. The Rust SDK `kernoid-client`, `kernoid-sync` and
`kernoid-e2e` are on crates.io (MIT), and kernoid's apps (`kernoid/apps`, MIT) release their 0.2.0 with it.

### Added

- kernoid's own apps sign in with OpenID Connect: every instance has a client for them built in (migration 0051,
  `kernoid_apps_client_id` in the discovery document), usable by every account of the instance; access tokens with the
  new scope `urn:kernoid:data` reach JMAP, CalDAV, CardDAV and WebDAV. Loopback redirect URIs match on any port
  (RFC 8252, 7.3). The Rust SDK logs in with it (`kernoid_client::oidc`) – and keeps a login for a restart
  (`Saved`, the refresh token only) and revokes it (RFC 7009).
- The audit log: the events of the tenant or the instance, newest first and for one object – `GET /v1/audit`,
  GraphQL `auditLog`, and a page in the web app's administration (with an account's history).
- An account's addresses – the primary one and its aliases: `GET /v1/accounts/{id}/addresses`, GraphQL
  `accountAddresses`, listed in the administration with "make primary" and "remove".
- Programs over HTTP – JMAP, WebDAV, CalDAV and CardDAV – log in with a username or verified contact address too,
  where the tenant allows them, as at the login page; IMAP, POP3 and SMTP still take addresses only (usernames are
  unique per instance, and those protocols do not name one).
- Sending as a group: a group may let its members send from its addresses (`PUT /v1/groups/{id}/send-as`, GraphQL
  `setGroupSendAs`, a switch in the administration); they appear among the members' JMAP identities, and submission
  accepts them.
- SRS for forwarded mail: a Sieve `redirect` keeps the original sender, rewritten into an address of the account's
  domain; bounces to it go on to the original sender (migration 0035, the secret in `srs_secret`). Before, the
  forwarding account was the sender and bounces ended with it.
- IMAP `SORT` (with `SORT=DISPLAY`), `THREAD` (`REFERENCES`, `ORDEREDSUBJECT`) and `QUOTA` (`GETQUOTAROOT`,
  `GETQUOTA`).
- `OAUTHBEARER` and `XOAUTH2` for IMAP and SMTP submission: an access token of kernoid with the new scope `mail`
  (shown at consent as "Read and send your email") logs a mail program in.
- JMAP over WebSocket (RFC 8887) at `/jmap/ws`: requests and push on one connection.
- Mailboxes shared with JMAP's `shareWith` (RFC 9670) by their owner; `myRights` says `mayShare`.
- DKIM with Ed25519 (RFC 8463) beside RSA, and changing keys: a new key (`kernoid tenant dkim-rotate`,
  `POST /v1/tenant/domains/{domain}/dkim-rotate`, GraphQL `rotateDkimKey`, the administration's domains page) signs
  once DNS shows its record, and the old one stops (migration 0036). Existing domains get an Ed25519 key that signs
  once its record (`kernoid-ed1._domainkey`, shown by the DNS check) is published.
- Changing kernoid's SAML key: a new key is in the metadata beside the old one and signs once activated
  (`kernoid saml-key`, `/v1/instance/saml-keys`, GraphQL `samlKeys`/`addSamlKey`/`activateSamlKey`, the
  administration's signing keys page; migration 0037).
- Links to files and folders for people without an account, with expiry and password: made in the web app or with
  kernoid's JMAP extension `FileLink/*`, opened at `/app/link.html#<token>` (`/v1/links/…`; migration 0038).
- JMAP Blob Management (RFC 9404): `Blob/upload` joins uploaded pieces, `Blob/get`, `Blob/lookup`. The web app
  uploads files over 16 MiB in pieces and sends a piece again when its connection breaks.
- Searching inside text files (JMAP `body` and `text`, the web app's new search box in Files), and emptying the file
  trash after a tenant's number of days (`kernoid tenant files-retention`, `/v1/tenant/files-retention`, GraphQL,
  the administration's settings; migration 0039).
- WebDAV `COPY` and `MOVE` between stores – one's own files, drives, what others share – where the rights allow;
  before, file managers got 502 and copied themselves.
- SAML single logout in the HTTP-POST binding, and at OpenID Connect `end_session`: an application's logout of a
  session from a SAML provider logs out at the provider too, then returns to the application.
- The first module, `clamav` (docs: Modules): content of tenants that switch it on is checked for malware by ClamAV's
  daemon before kernoid keeps it – uploads and files while they are stored (refused with HTTP 422, WebDAV 403), mail
  at the MX and at submission before it is accepted (`554 5.7.1`), IMAP `APPEND`. `deploy/compose` has the service
  `clamav` (profile `clamav`). Tenants see and switch the modules the installation offers with
  `GET /v1/tenant/modules`, GraphQL `tenantModules`, and in the administration's settings; only modules the
  installation has switched on can be switched on.
- The web app's calendar shows a week or a day besides a month, and changes or deletes one event of a series on its
  own (JMAP `recurrenceOverrides`) – or, as before, the whole series. The terminal app does the same (`E`, and `o`
  when deleting).
- JMAP `FileNode/copy` (RFC 8620, 5.4): nodes – a directory with what it holds – copied from another store the
  caller reads, a file's copy sharing its content; `onSuccessDestroyOriginal` moves them. The web app copies and
  moves files and folders between one's own files, team folders and what others share.
- The web app's administration keeps an account's Sieve scripts: written, checked by kernoid (its compile errors
  shown), switched on or off, removed.
- Links to a folder can let people add files – beside viewing, or as a drop box that hides what is in it (`mayRead`,
  `mayAdd` on `FileLink`; `POST /v1/links/{token}/files`; migration 0042). A name already taken gets a number;
  nothing is replaced. The web app makes them (Link → "People can") and its link page uploads with progress. Whoever
  made the link gets one email naming what came in, once nothing more has come for two minutes (migration 0043).
- The account page lists the services one logs in with, links further ones and unlinks them
  (`/v1/account/idp-links`, `/v1/account/idp-providers`; SDK `idpLinks`, `linkableProviders`, `unlinkIdp`). The last
  way to log in is never unlinked.
- The terminal app answers the mouse: a click chooses a tab or a row (a second one opens it), the wheel moves
  through lists and scrolls messages.
- The terminal app makes and removes links to files and folders – to view, to view and add, or a drop box; with an
  expiry and a password (`L`) –, edits the vacation response in the editor (`V`), searches a store's files by name
  and content (`/`), and copies and moves files and folders, also between stores (`m`).
- The Kubernetes operator makes an Ingress to the `api` role when the `Kernoid` asks for one (`ingress`: hosts,
  class, TLS Secret, annotations); its ClusterRole may now manage Ingresses.
- A Helm chart for the Kubernetes operator (`deploy/helm/kernoid-operator`): the CustomResourceDefinition and the
  operator, for every namespace or one (a Role instead of the ClusterRole); CI lints it and checks its
  CustomResourceDefinition, and pushes it with each release to `oci://ghcr.io/kernoid/charts/kernoid-operator`.
- Emails kernoid writes itself – invitations, notices of files added through links – are in German or English: the
  account's choice (account page, `/v1/account/language`, `kernoid account language`), else the tenant's
  (Administration → Settings, `/v1/tenant/language`, GraphQL `setTenantLanguage`, `kernoid tenant language`), else
  English (migration 0044).
- The web app's administration saves an account's mailbox as an mbox file and imports one into it (up to 2 MiB in
  the browser; larger ones with `kernoid mail import-mbox`).
- The web app shows an HTML email in its original layout too ("Original" beside "Readable"): served as a page of its
  own (`/jmap/view`) in a sandbox – its styles and embedded images, no scripts, no forms, nothing loaded from
  elsewhere, so no tracking pixels.
- A vacation response for every account: JMAP `VacationResponse` (RFC 8621, 8) and a section in the web app's account
  page; delivery answers as a Sieve `vacation` does, after the account's own script (migration 0041).
- The terminal app saves an event as an `.ics` file and the contacts listed as a `.vcf` file, and imports both (`X`,
  `I`; through calcard, as kernoid stores them; imported events invite nobody).
- The terminal app keeps every address, phone number and organisation of a contact, with their labels (`(work)`,
  `(private)`, for phones also `(mobile)` …) – one line each in the editor; before, it showed the first and saving
  kept only that.
- The web app shows new mail as a notification of the browser while it is open in the background (switched on in
  the account page, kept per browser).
- The web app on a phone: the page no longer runs wider than the screen – the sections scroll in a row of their own,
  the files view shows its stores above the folder, the mail view its mailboxes and "Write" above the list.
- Kubernetes: the operator `kernoid-operator` (in the image; `deploy/kubernetes`, docs: Operations) runs kernoid as a
  resource `Kernoid` describes – the schema migrated with a new image before the processes are replaced, one
  Deployment and Service per role, non-root pods with a read-only root filesystem.
- Images for `linux/arm64` besides `linux/amd64`, built on runners of each architecture.
- `scripts/upgrade-check.sh`: an installation of a release, with mail and a file in it, upgraded to a new image and
  checked; CI runs it from the last release for every image of `main`.
- The directory over LDAP (docs: Directory, RFC 0003, 8): each tenant's people and groups at `o=<tenant id>`, read
  only, for software that reads users from a directory – `inetOrgPerson` and `groupOfNames` with `mail`, `member` and
  `memberOf`. Binds over LDAPS or StartTLS with the login name or DN and an app password (or the password without a
  second factor); a new process role `ldap` and the table `[ldap]`.
- The module `jitsi` (docs: Modules): video meetings in a Jitsi Meet with JWT authentication. A calendar event in the
  web app gets a meeting with one button; its link goes into the event (`virtualLocations`, iCalendar `CONFERENCE`)
  and its description, and sends whoever opens it on to Jitsi with a token kernoid signed for that room – the
  meeting's owner as moderator –, to the login, or (with `guests = true`) in as a guest (migration 0040).
- `http.public_port`: instances reached on a port other than 443 or 80 name it in their issuer and links (JMAP);
  `deploy/compose` sets 8080.

- The web app's mail: folders of one's own, nested, renamed, moved and deleted; emails moved by dragging them – also
  several at once – onto a folder; the Trash marked, emptied with one button and kept as long as the account chooses
  (`GET/PUT /v1/account/mail-settings`; retention takes the account's days over the tenant's); writing with formatting,
  sent as HTML with the plain text alongside, from a default sender the account chooses; attachments shown in place.
- Sending later and taking back (JMAP, RFC 8621, 7): a submission held with `HOLDFOR` or `HOLDUNTIL` (up to 60
  seconds; `maxDelayedSend`, `FUTURERELEASE`) is `pending` until its time – nothing is delivered or queued –, can be
  `canceled` until then, and is sent by the worker (every two seconds). The web app says when an email is sent and,
  if the account chose to wait 5 or 10 seconds (`undo_send_seconds` of the mail settings; off by default), offers to
  take it back – the writing window opens again. Migration 0046.
- Shared mailboxes in the web app: each one the account may use appears with its folders beside its own, marked
  private or shared, under its address or a name the account gives it (`PUT
  /v1/account/mail-settings/mailbox-names/{account}`; migration 0047) – the address shows on hover; writing
  offers the addresses it may send as, and such an email is kept in and sent from the shared mailbox.
- Pictures of accounts (`PUT/DELETE /v1/account/avatar`, `GET /v1/avatars`, `GET /v1/avatars/{account}`; PNG, JPEG or
  WebP up to 1 MiB, sealed like files, seen by the tenant); everyone else shows their initials. Migration 0045.
- A new look for the web app: icons throughout, IBM Plex Sans, a comfortable or compact density, the theme as icons,
  the account's menu behind its picture, a bar at the bottom on phones.

- Post-quantum key exchange (RFC 0006, 2): every TLS connection kernoid makes or takes – HTTPS, SMTP, IMAP, POP3,
  LDAP, PostgreSQL, ACME, the operator's and the terminal app's – prefers the hybrid X25519MLKEM768 over X25519.
  Clients without ML-KEM connect as before.
- End-to-end encryption with OpenPGP (RFC 0006; docs: Mail, Files, Calendars and contacts): content only its owners
  can read. Keys are made by the account's client – post-quantum (RFC 9980) or compatible – and kernoid keeps their
  public part and copies of the secret key only as the client protected them (migration 0048). The JMAP extension
  `https://kernoid.dev/jmap/openpgp` (`OpenPgpKey/*`, `E2eSettings/*`); the Web Key Directory serves the keys in use,
  and mail sent through the queue carries Autocrypt. `apps/e2e` (MIT) is the library behind it, `@kernoid/e2e` in the
  web app as WebAssembly.
- End-to-end encrypted mail: an account that switches it on gets incoming mail encrypted to its key after Sieve, the
  spam filter and the malware scan (PGP/MIME, the subject protected after RFC 9788); the worker encrypts what it
  stored before. The web app and the terminal app read such mail, and send encrypted and signed when every recipient
  has a key – known locally or from their Web Key Directory.
- Vaults: directories only their members can read (migration 0049). Names and content are encrypted in the browser;
  sharing a vault hands its key to the members who have one. WebDAV and the content search leave vaults out.
- Encrypted calendars and address books (migration 0050): a new collection can be made encrypted; its events and
  contacts are encrypted in the browser. CalDAV and CardDAV do not show such collections, and their events send no
  invitations.
- The tenant's policy for end-to-end encryption – mail, vaults, calendars and address books each allowed, required or
  forbidden – and recovery through the tenant's recovery key, made in the administrator's browser
  (`GET /v1/accounts/{id}/e2e-recovery-copy`; REST, GraphQL, CLI and the administration).
- kernoid's Rust SDK, `kernoid-client` (`apps/client`, MIT): JMAP for mail, files, calendars and contacts, push,
  end-to-end encrypted mail, finding a server through DNS and `.ics`/`.vcf` files – async on tokio, made from the
  terminal app's protocol layer. The terminal app and kernoid's apps use it.
- `kernoid-sync` (`apps/sync`, MIT): a folder kept in step with a file store – changes read from the journal, the
  folder scanned, a change on both sides kept as a copy, deletions carried over to the trash; the state in SQLite.

### Changed

- The terminal app is licensed under the AGPL-3.0-or-later like the server (it was MIT) and built on the Rust SDK;
  its MIT code lives on in the SDK. It goes into no app store, so the AGPL costs it nothing.
- A tenant's requirement of a second factor now holds for its accounts' data too: JMAP (the web app's mail,
  calendar, contacts and files), CalDAV, CardDAV, WebDAV and the modules' routes take a session only with the factor
  (after the grace period), and an app password can only be added with it. A session from a password alone opens the
  account page, which asks for the factor.
- The web app and the login UI are written in Svelte 5 (they were Solid and plain TypeScript); they look and behave
  as before. The administration's requests are typed from the OpenAPI document.
- kernoid carries the login UI and the web app in its binary. `http.login_ui` and `http.web_app` have no default any
  more: set, they name a directory with a build to serve instead (development); the image no longer has
  `/usr/share/kernoid/login` and `/usr/share/kernoid/app`.
- OpenAPI: the mail grant, an account's linked identity provider and the tenant's login policy are the schemas
  `MailGrantView`, `IdpLinkView` and `TenantPolicy` – they had the names of other schemas, so the document described
  them wrong.
- The web app's content security policy allows WebAssembly (`'wasm-unsafe-eval'`) and `blob:` images and media, for
  end-to-end encryption.
- The worker logs every delivery attempt – delivered, deferred or bounced – with the recipient's domain (never the
  address); before, successful deliveries left no trace above debug.

### Upgrading from 0.1

- Take the new `deploy/compose` with the new image: the 0.1 image refuses the module settings the new compose file
  passes (`[modules.clamav]` did not exist).
- `kernoid migrate` adds migrations 0034 to 0051 (CI's upgrade check runs them from 0.1.0 with mail and files in it).
- DKIM: each domain gets an Ed25519 key beside its RSA key – publish the new TXT record `kernoid-ed1._domainkey`
  that the domain's DNS check shows; mail is signed with it once DNS has it.
- A configuration that set `http.login_ui` or `http.web_app` to the image's old paths must drop them: those
  directories are gone, and the built-in login UI and web app serve instead.
- The image is `ghcr.io/kernoid/kernoid:0.2.0` (or `:0.2`), for `linux/amd64` and `linux/arm64`; set
  `KERNOID_IMAGE` to it where 0.1.0 was named.
- Nothing else changes by itself: LDAP, ClamAV and Jitsi stay off until configured; end-to-end encryption is allowed
  for every tenant but on for no account until it makes a key and switches it on.

### Fixed

- `CalendarEvent/query` with `expandRecurrences` returns a single event as itself – its own id, no `baseEventId` –
  and only recurring events as instances; clients showed every event as repeating. `CalendarEvent/set` refuses a
  `start` that is not a LocalDateTime (`invalidProperties`) instead of storing the event without one.
- A new screen of the login page puts the focus on its first field; it went to the heading.
- WebDAV answers began with two XML declarations – not well-formed, and file managers (macOS Finder, Windows) refused
  to connect.
- An account with only a password in a tenant that requires a second factor got a page that reloaded without end: the
  login now asks for the second factor (or has one set up), and the web app no longer sends such a session back to the
  login.
- The web app's lists said they were empty ("No links yet.") while still loading; they say "Loading" now. On a phone,
  file rows show their actions below the name, the search box of Files has a row of its own, the administration's
  pages are one row that scrolls, and the open section stays in sight.
- Linking a provider to one's account needs a recent login, as adding a passkey or an app password does: a session
  taken over could otherwise add a lasting way in. So does confirming a proposed link (the login page always logs in
  for it).
- An event of a series moved to another time kept its recurrence id only as the new time: JMAP showed it without
  the changes of its override; and an override without a duration of its own lasted to the end of its day in
  iCalendar – it now takes the series' duration.
- The web app shows PDFs and other files in place: its viewer asks for downloads with `inline=1` – they were sent as
  attachments, which browsers saved instead of showing.
- A download whose content cannot be read answers with a problem (500) instead of an empty, broken response.
- So does an mbox export whose first email cannot be read (503, "stored content could not be read"); an email that
  cannot be read later on ends the export and is logged.

### Known gaps

Marked `OPEN` in the documentation, among them: uploads resumed after the page was closed, search in PDF and Office
files, single logout from the administration's sign-out, who may read the LDAP directory, links and groups in vaults,
invitations from encrypted calendars, post-quantum signatures in OpenPGP, Web Push while the web app is closed.

## [0.1.0] – 2026-10-28

The first release, a pre-release. kernoid runs an organisation's email, logins and files as one system on PostgreSQL and
S3-compatible object storage, in one container image. It is for trying out and testing – not yet for data that must
not be lost: there has been no external security audit (planned before 1.0), and the formats may still change.

### Identity and login

- Instances, tenants (each with its own domains, verified over DNS), accounts, groups, roles (built in, a tenant's
  own, instance roles), projects with roles, authorizations and grants to other tenants – identity and administration
  as events, the audit trail as data ([RFC 0001](kpr/0001-data-and-event-model.md)).
- Accounts with a mailbox, external accounts for logins only, shared mailboxes, team folders; logins by address,
  username or verified contact address; services (mail, files) per account with the tenant's rules and approval;
  registration ([RFC 0003](kpr/0003-accounts-logins-services.md)).
- Passwords (Argon2id), TOTP, passkeys (also as the only factor), recovery codes, a second factor required per
  tenant or application, device tokens against lock-outs, sessions in an HttpOnly cookie or as bearer tokens.
- OpenID Connect provider: authorization code with PKCE, refresh tokens, consent and `offline_access`, opaque or JWT
  access tokens, introspection, front- and back-channel logout, signing keys that rotate by themselves.
- Logging in with other OpenID Connect and SAML 2.0 providers (signed requests, encrypted assertions, single logout),
  SCIM 2.0 for directories, ACME for certificates.
- The administration API in REST (OpenAPI) and GraphQL, with the same permission checks; the operator's CLI.

### Mail

- The MX with SPF, DKIM, DMARC, ARC and iprev, a basic spam filter, Sieve, groups as distribution lists; submission
  with app passwords; the queue in PostgreSQL with DKIM signing, MTA-STS and DANE, bounces; DNS checks of the
  tenant's records ([RFC 0002](kpr/0002-mail-data-model.md)).
- JMAP Mail with push, IMAP4rev2/rev1, POP3 (off by default); shared mailboxes and access per mailbox; full-text
  search, retention of trash and junk, mbox import and export; autoconfiguration for mail programs.

### Calendars and contacts

- CalDAV and CardDAV, JMAP Calendars and Contacts, invitations over iTIP/iMIP, sharing of calendars and address books
  ([RFC 0004](kpr/0004-calendars-and-contacts.md)).

### Files

- Each account's files and the tenant's team folders (drives), JMAP FileNode, WebDAV (class 1 and 2) for the file
  managers of operating systems, sharing with people and groups, versions, files of any size streamed in sealed
  parts ([RFC 0005](kpr/0005-files.md)).

### Apps (MIT)

- The web app at `/app/`: mail, calendar, contacts, files with previews of images, audio, video, PDF and text, the
  account (second factors, app passwords, how to connect programs), administration of the tenant and the instance;
  light, dark or as the system; German and English.
- The login UI at `/login`, the TypeScript SDK `@kernoid/sdk`, the terminal app `kernoid-tui` (`apps/tui`).

### Security

- Content is encrypted per tenant before it reaches object storage; two database roles keep the runtime from
  changing events.
- Downloads carry `nosniff` and a sandboxing Content-Security-Policy, so uploaded HTML or SVG cannot run scripts on
  the instance's origin.

### Known gaps

Marked `OPEN` in the documentation, among them: public links to files, resumable uploads, SRS for forwarded mail,
OAUTHBEARER and LDAP, IMAP `SORT` and `THREAD`, a week and a day view, an audit log in the web app, a Kubernetes
operator – planned for 0.2.

[Unreleased]: https://github.com/kernoid/kernoid/compare/v0.14.1...HEAD
[0.14.1]: https://github.com/kernoid/kernoid/compare/v0.13.3...v0.14.1
[0.13.3]: https://github.com/kernoid/kernoid/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/kernoid/kernoid/compare/v0.13.0...v0.13.2
[0.13.0]: https://github.com/kernoid/kernoid/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/kernoid/kernoid/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/kernoid/kernoid/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/kernoid/kernoid/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/kernoid/kernoid/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/kernoid/kernoid/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/kernoid/kernoid/compare/v0.8.6...v0.9.0
[0.8.6]: https://github.com/kernoid/kernoid/compare/v0.8.5...v0.8.6
[0.8.5]: https://github.com/kernoid/kernoid/compare/v0.8.4...v0.8.5
[0.8.4]: https://github.com/kernoid/kernoid/compare/v0.8.3...v0.8.4
[0.7.0]: https://github.com/kernoid/kernoid/compare/v0.6.0...v0.7.0
[0.3.0]: https://github.com/kernoid/kernoid/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/kernoid/kernoid/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/kernoid/kernoid/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/kernoid/kernoid/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/kernoid/kernoid/releases/tag/v0.2.0
[0.1.0]: https://github.com/kernoid/kernoid/releases/tag/v0.1.0
