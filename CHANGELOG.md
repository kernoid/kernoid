<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Changelog

What changes from release to release, for those who run kernoid and those who build on it. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org) –
before 1.0, a minor version (0.2) may change the API and the configuration, and says how to upgrade here.

## [Unreleased]

What a review of 0.10.0 found, and what the programs built on kernoid asked for.

**Upgrading:** stop the old workers, run `kernoid migrate` (migrations 0171 to 0204), then start the new version: old workers
do not know the leases of the mail queue (0181).
**Whoever ever changed the main key:** put the old one back into `encryption.previous_main_keys` and run `kernoid keys rewrap`
again before removing it. Not everything it sealed was sealed again (below); `kernoid keys status` now counts all of it.
**Behind a reverse proxy** kernoid reads `X-Forwarded-*` alone unless told otherwise (below).
**Applications that use `mail`, `urn:kernoid:data` or `urn:kernoid:data:tasks`** – all but kernoid's own – need the consent of
each person. Sessions stay, and access tokens already issued work until they end, an hour at most. At its next refresh an
application without a recorded consent to these scopes gets `invalid_grant` and sends the person through the login once,
where they are asked. `prompt=none` answers `consent_required` until then. Whose consent covers the scopes notices nothing.
**Own login pages:** the browser must send kernoid's cookies with `/v1/idp-logins/…` (`credentials: "include"`); a page on
another site gets none and keeps its own mark of the login it started (docs/login.md). An own account page has to handle
`#link=…` with `own: true`, and `mfa-required` where the account has a second factor. Logins at a provider that are under way
during the upgrade start again.
**Tenants with a "Sign in with …" provider of their own:** new people whose address is not on a verified domain of the
tenant have it as an unverified contact address: they do not log in with it, and get no messages there, until they
confirm it on their account page with a code sent there, or an administrator marks it as verified. Accounts that exist are
not changed.
**SAML providers** that send no `InResponseTo` in `SubjectConfirmationData`, or conditions beyond audience, one-time use and
proxy restriction, are refused. A session ends no later than the provider says its own does (`SessionNotOnOrAfter`): a
provider that sends a few minutes there logs people out that often (docs/federation.md). With transient NameIDs, `register` creates no accounts.
**Mail:** emails that IMAP programs marked `\Deleted` before the upgrade and had not expunged keep the mark only where it can
only have been meant for that one mailbox; all others lose it and are simply there again.
**JMAP clients that send large attachments:** `maxSizeAttachmentsPerEmail` is now the size of the largest message
(`mail.max_message_size`, 50 MiB by default), no longer that of the largest file.
**Programs built on the crates:** those with a queue of their own run `jobs::migrate` (or `MIGRATOR`) and grant the runtime
role again (`jobs_grant_runtime`); `kernoid-auth`'s `Sessions::put`, `remove` and `remove_logins` return a `Result`, and
`Principal::email` is empty unless the provider says that the address is verified; writing into a full relay no longer
fails, the entry waits and `StreamsReport::queued` counts it. The work directory of `kernoid-runner` must belong to its user
or root, and nobody else may write in it.

### Security

- **Redirect URIs:** the exception for loopback addresses (any port) compared text, so that
  `http://127.0.0.1:1@evil.example/…` counted as the registered `http://127.0.0.1/…` and an authorization code could be
  sent to a foreign host. A loopback redirect URI is now parsed, and only its port may differ; redirect URIs with a
  userinfo, a backslash, white space or control characters are refused everywhere, in the wallet's checks, too.
  Affects 0.2.0 to 0.10.0, for applications with a registered loopback redirect URI.
- **Consent for mail and data:** an application gets `mail`, `urn:kernoid:data` and `urn:kernoid:data:tasks` only once
  the person agreed to exactly these scopes – with a code, a device, a refresh token and `prompt=none` alike, whatever
  the application's settings say. Only kernoid's own built-in application is exempt.
- **SAML:** canonicalizing a signed document took quadratic work before its signature was checked, so that one request
  could keep a worker busy for a minute. It is linear now, bounded, and does not run on the async runtime.
- **Logins at a provider belong to the browser that started them** (OpenID Connect and SAML): a foreign login could be
  slipped to somebody's browser, or linked to their account. The login starts at `/idp/start`, which leaves a cookie;
  the answer is taken only with it. Linking from the account page is confirmed with the account's own session.
- **Addresses claimed by a tenant's own provider** at registration count as verified only on the tenant's verified
  domains.
- **Uploads belong to whoever made them** (RFC 8620, 6.1; migration 0203): in an account shared with others, everybody who
  reached it could read and use an upload nothing had taken yet, if they knew its id. `kernoid-mail`: `put_upload`,
  `upload_info` and `upload` take the uploader.
- **Tokens of a deactivated application** open nothing any more: neither userinfo nor JMAP, DAV, IMAP and SMTP.
- **LDAP:** a bound connection ends when its account is deactivated (at the next search) or its login is taken away
  (within five minutes).
- **SAML:** each `AudienceRestriction` must name kernoid, unknown conditions refuse the assertion, the subject
  confirmation must name the request, and a session that is over at the provider begins none. A transient NameID
  registers nobody.
- **Credentials (OpenID4VCI):** one access token issues once, also for requests at the same moment; a revocation can no
  longer be overwritten by another change of the status made at the same time.
- **Login page:** `?next=` leads only to the page's own origin.
- **Changing how an account logs in needs its second factor** (KPR 0003, 12). Once an account has TOTP or a passkey,
  recovery codes, TOTP, passkeys, linked providers and credentials, app passwords and the password change only in a recent
  session that passed a second factor; `401` with `urn:kernoid:problem:mfa-required` otherwise, whatever the tenant requires.
  Until now the password alone was enough to make recovery codes of one's own and pass as multi-factor with them. The first
  factor is still set up with the password; the account page and the login page ask for the factor.
- **What a stronger account keeps is as well guarded as its password** (KPR 0002, 12.3). Giving access to an account's mail,
  calendars, address books and files, its Sieve scripts, exporting and importing its mailboxes and collections, and the copy
  of its encryption key need, besides `accounts.manage`, every permission the account holds – over REST and GraphQL. Letting
  someone join a group such an account shares with needs them too, over SCIM as well. **Who loses what:** a `user_manager`, and
  any role with `accounts.manage` but not all of the other person's permissions, no longer does this for tenant and instance
  administrators or other accounts with more permissions than their own. Unchanged: accounts without permissions,
  shared mailboxes, drives, one's own account, taking access away, quotas and lists, and the operator's CLI.
- **Aliases and linked providers of a stronger account** need every permission it holds to change (KPR 0001, 7.4), over
  SCIM the primary address too: a `user_manager` could move an administrator's alias to their own account, and a directory
  rename an administrator's login.
- **Guessing side by side is bounded.** An attempt at a password or code is booked before it is checked, so that many at
  once get no further than one after another; right logins at the same moment wait for each other instead of being
  refused. Programs (IMAP, SMTP, DAV, LDAP) count unknown names like known ones and answer them equally slowly. An IPv6
  client counts as its /64 network.
- **Requests without a login leave less behind:** starts of a passkey login are counted per client address; a contact
  address gets at most five registration codes per 15 minutes; a new registration no longer ends one under way for the same
  address.
- **Over HTTPS only the cookie `__Host-kernoid-session` counts.** The name without the prefix, which a sister domain
  could set, is ignored.
- **`kernoid-auth`:** `next` leads only to paths of the program (a backslash or tab led elsewhere); an unknown key id fetches
  the provider's keys at most every 30 seconds; a logout token counts once and until it expires; an email address counts
  only if the provider says that it is verified.
- **A sender check that DNS did not answer is no failed one, and no passed one** (KPR 0002, 9.3). DMARC gives `temperror` if an
  aligned SPF or DKIM check had no answer; with `p=reject` the client is asked to try again (`451 4.7.0`) instead of being
  refused for good.
- **More than one `From`:** a message with several `From` headers is refused (`550 5.6.0`), as is one with addresses of more than
  ten domains in it; with several domains each is checked by DMARC and the strictest outcome counts. Until now only the
  first was.
- **Forged `Authentication-Results`** that claim kernoid's host name are removed however they are folded, quoted or commented.
- **DANE cannot be switched off by disturbing DNS** (10.4): if nobody can say whether a domain's MX records are signed, its mail
  waits instead of going out as if there was no DANE.
- **Parsers that took quadratic or exponential time:** a message with very many header parameters, and IMAP `LIST` with many
  wildcards, could each keep a processor busy for hours. A header section of more than 1 MiB is refused (`552 5.3.4`).
- **IMAP, POP3 and submission check access again** (11.2): a session of an account that was deactivated or lost its mail ends,
  and shares withdrawn or reduced count at once. Until now they held until the program disconnected.
- **Names of attachments bring no line break** (`kernoid-mime`): CR, LF and NUL in a parameter – percent-encoded (RFC 2231), in
  pieces, or plain – become a space, as in encoded words. When a message is written, a part's media type and `Content-ID`,
  which JMAP takes from the client, cannot add a field to its header any more.
- **IMAP before the login** reads at most 64 KiB for a command; an `APPEND` of the largest message size was read from anyone.
- **Invitations by mail: what is stored decides who may change an event** (KPR 0004, 7). Who knew the `UID` of an event could
  replace it with a `REQUEST` or remove it with a `CANCEL`, naming themselves as its organizer, from outside or from
  another account of the installation. Now only the organizer of the stored event may, or who that event names as their
  secretary (`SENT-BY`); events the account organizes itself, or that have no organizer, are never changed by a message.
  `REPLY` and `REFRESH` count from attendees of the stored event only.
- **Keys of encrypted collections** (KPR 0006): `CollectionKey/get` and `/set` checked the right to a collection against
  the account named in the call, but not that the collection is in it, so that one's own account opened the way to
  the members and sealed keys of anybody's collection. Now both are bound to the account in the transaction.
- **Memory of JMAP requests** (KPR 0002, 11.1): result references, contents of blobs, attachments and the answers of a request
  share one budget of bytes – twice the largest message, at least 64 MiB –, counted before anything is copied or loaded.
  A small request could fill the memory of the server before. Beyond it a method answers `requestTooLarge`, a single
  email or upload `tooLarge`. Attachments of one email are at most `mail.max_message_size` together, and lists of ids
  and properties 500 long.
- **Held emails are canceled by who may send:** guests who may only read a mailbox could cancel its owner's submissions.
- **WebDAV and JMAP: what one may not rename in a vault keeps its encrypted name** (KPR 0005, 11.1): changing
  `kernoid:encryptedName` needs `mayRename`, like any other name.
- **A public link gives no right its maker does not have:** one that reads needs `mayRead` on the node, as one that adds
  already needed `mayAddChildren`.
- **Passwords of public links:** attempts are counted before they are checked, so that many at once are no more than ten in
  a window.
- **WebDAV keeps its locks and conditions:** `If-Match`, `If-None-Match` and `If` are heeded by every method that writes,
  and a lock covers what lies below it.
- Checking a chain of certificates (DANE, credentials, evidence packages) takes at most 100 signature checks and 64
  certificates: a peer that sent a handful of certificates of the same name and key could keep a thread busy for
  minutes.
- `kernoid-proof` prints text of a package in quotation marks and on one line: a claim could contain what looked like a
  line of the report. `verify` exits with 1 for a package without events, and reads a file no further than `--max-size`.
- After somebody left a space, the mark that a stream needs a new key is kept in the same step as the roster's record. It
  was lost when the device was interrupted in between, and the device went on writing under the key the removed one knew.
- The relay checks once more, with the space locked, that a device is still a member and its token still the newest: a
  request on its way while its device was removed could still be taken.
- An invitation to a space at a relay is good for 24 hours; the inviting device admitted whoever came later, too.
- A device's store of spaces (`Store::open`) is readable by its user alone (`0600`), an existing one from its next
  opening on.
- **The limit of requests without a login** (`requests.anonymous`, KPR 0021) was lifted by any `Authorization` header on
  routes that do not answer 401, GraphQL among them. Requests are now counted unless a check recognised their login; an
  address that is refused is served only what comes with a session or token that holds, or with credentials recognised in
  the last ten minutes.
- **Secrets of container jobs** stood on the command line of podman or docker, which every user of the machine reads.
  `kernoid-runner` now gives the tool their names alone and the values through its environment or a private file.
- **A runner's job ended only its first process** at its time limit or when cancelled; what that had started, and
  containers, ran on. The whole process group now gets `SIGTERM`, `SIGKILL` five seconds later, and a container is
  removed by its name. The directory of an attempt is private to the runner's user, and a result that is a link is refused.
- **Assertions of access schemas** (KPR 0016, 10) let through a tuple that breaks them only later, and tuples for everyone
  (`t:*`) where a named subject broke them. Both are refused now – a schema or change that was accepted may be refused.
- **The kinds of notifications** an account sees are kernoid's and those of programs its tenant runs or was granted; it
  saw those of every tenant of the installation.
- Metrics count methods that nobody serves as `other`: every invented one made series that stayed.
- **Only the headers the reverse proxy sets are believed.** A trusted proxy that sets `X-Forwarded-*` passes a
  `Forwarded` header on as the client wrote it, and kernoid (and `kernoid-relay`) preferred that one: a client could choose
  the host – and with it the instance – and the address that limits and logs go by. The new setting
  `http.forwarded_headers` says which family the proxies in `http.trusted_proxies` set: `x-forwarded` (the default) or
  `forwarded` (RFC 7239); the other is never read. An address before a hop that cannot be read (`for=unknown`) no longer
  counts as the client either.
- `kernoid check-config` no longer prints the secrets of modules (`[modules.jitsi] app_secret`): of a module it shows the names
  of the settings and whether it is on. Whoever kept or sent such an output should change the secret.
- NixOS: the files of `services.kernoid.environmentFiles` are read as `KEY=value` lines and no longer run by the shell: a
  value with `$(…)`, backticks or `$` was evaluated, as the user the service runs as.
- The containers of the Compose examples run with a read-only file system, without capabilities and without new privileges;
  the pods of the Kubernetes operator get no token of the cluster's API.
- A `.env` anywhere in the repository is ignored by Git and left out of the image build, not only that of
  `deploy/compose`.
- SDK and apps: an encrypted message is shown to be from the address it was delivered from. Another sender named inside
  is only a claim: the app warns of it, answers do not go to it, and the signature counts only for the sender shown.
- SDK: a server address with a user part, a backslash or white space is refused; whether a host is this device – the
  only one allowed without TLS – is asked of the address as it is connected to.
- Folder sync: nothing is written, replaced or deleted through a symbolic link in the folder.
- Apps on desktops: a file that would run a program or change settings is saved, not opened, and on Windows what is
  opened is marked as coming from elsewhere. Copies opened in other apps, files of vaults among them, are removed at the
  next start and when signing out.
- Apps: signing out takes the stores out of Finder, the Files app and Explorer and ends the logins made for them.
- **An encrypted email is shown from the address it was delivered from** (KPR 0006, 5.4). The web app checked the signature
  against that sender's keys, but showed the `From` inside the encryption as the one who signed: anybody with a key could
  write in another name and have it confirmed. It now warns of a sender named only inside, and replies do not go there.
- **The login leads to pages of its own origin only**: `/login/account?next=` took addresses with a tab, a line break or a
  backslash for paths of the instance and led to another site after logging in.
- **An email goes out as the lock in the web app says**: with a recipient without a key added just before sending, it
  went out unencrypted while the lock still showed. Now neither it nor its attachments leave the page until one agrees.
- **A name with a comma in an email address stays one recipient** in the web app: replying to `"Smith, eve@example.org"
  <…>` added an address of the sender's choice.
- **Files dropped on the web app while a vault on a space is open go into the vault**: they went into the folder around it,
  unencrypted. If the vault does not take them – still opening, read only, busy –, the app says so.
- **Encrypted mail names the sender it was delivered from.** The `From` inside the encryption was shown as the sender,
  with a signature checked against the keys of the one outside – so anyone with a key of their own could write in
  somebody else's name, "signed by the sender". One function decides now for every client
  (`kernoid_crypt::openpgp::mime::sender`, in the browser `Decrypted.sender`; KPR 0006, 5.4): the sender outside is
  shown, "signed" is said only of that one, and another one inside is a warning (`Email::claimed_from` in the Rust SDK).
  An entry of a `From` without an address, or with an address twice, never counts as verified.
- **Terminal app: nothing of a message becomes a header line of the answer.** A line break in a subject, a display name
  or an attachment's name (through encoded words) could add `Bcc:` or `Attach:` – a file of your computer – to the text
  the editor opens. Values are written on one line, in the forms of events, tasks and contacts too; decoded words bring
  no line break into a header field anywhere (`kernoid-mime`).
- **Terminal app: DNS alone no longer decides where the password goes.** A server that `_jmap._tcp` names outside the
  domain of the address is confirmed on the terminal, once (kept in `$XDG_STATE_HOME/kernoid/servers`); none is tried
  when the TLS handshake with the domain fails; the questions to DNS have a random id. *Upgrading:* scripts without a
  terminal name such a server with `--server`.
- **Markdown: the output is bounded.** 32 KB of short table rows became 160 MB of HTML, 64 KB of references 256 MB.
  Rows are filled up, and references resolved, up to the length of the document (at least 100 000 cells or bytes).
- Object identifiers with an arc of more than 128 bits are refused; one could pass for another in `Oid::is`.
- HTML as text: an `<svg>` or `<math>` left open no longer hides what a browser shows after it, nor does a `<head>`.
- TypeScript SDK: an ID token without `exp` is refused.

### Added

- **Upload sessions** (KPR 0005, 5.1; migration 0204; JMAP extension `https://kernoid.dev/jmap/upload-sessions`): a large
  file goes up in parts that belong together. Whether there is room is said before anything is sent; no part is
  displaced while others are on their way; the time to finish runs from the last part; the parts become the file without
  being stored again. The web app, the sync and the Rust SDK (`Client::upload_large`) use them where the server offers them;
  `Blob/upload` and the plain upload work as before. **Upgrading:** a proxy in front has to let `PUT` through below
  `/jmap/upload/`.
- **Confirming one's own contact address:** the account page shows the address and, while it is unverified, sends a code
  there; entering it verifies the address (`GET /v1/account/contact`, `POST /v1/account/contact/code` and `…/confirm`; in
  the SDK `contact`, `sendContactCode`, `confirmContact`). It needs a session, and a kernoid that sends mail. A code is
  good for an hour and five tries (KPR 0003, 1).
- **`kernoid-auth`: where people go after logging out** – `Auth::with_after_logout(url)`, an address registered with
  the application (`post_logout_redirect_uris`).
- **Into the trash of a store one cannot see** (KPR 0005, 4 and 9): `FileNode/set` takes `"kernoid:trash": true` as the only
  change of a node; the capability says so with `"kernoid:trash": true`. It needs `mayDelete`. What somebody deletes
  in a share goes to the owner's trash this way. Who cannot see the
  trash learns nothing of it: the node is gone for them.
- **`[blob] kind = "folder"`** (KPR 0008, 5): on a single machine, content as files below one directory instead of S3,
  also mail and files. In the kit `kernoid_blob::objects::FolderObjects`.
- **A relay alone with a place for large originals** (KPR 0025, 2): `Relay::with_blobs` and `remove_unneeded_objects`, and
  `[blob]` in the configuration of `kernoid-relay` – a folder or S3 for those above 64 KiB. What its database has stays
  readable. `kernoid_relay::migrate` makes one more table; the program does it when it starts.
- `kernoid-spaces`: `Transport::send_dated` (with a default), `transport::read_date`, `Streams::delayed`,
  `Streams::recovery_codes`, `Store::written_with`, `StreamBackend::add_roster_records` and `persist` (with defaults).
- **Handing over a job** (KPR 0018, 4.4): a program may answer for each job before a runner gets it (`Handover`,
  `router_with_handover`): complete the payload – which is neither stored nor logged –, refuse the job with a reason, or
  put it off.
- **Jobs bound to accounts** (KPR 0018, 4.2): `NewJob::accounts` names the accounts whose runners may have a job; the server
  compares them with the account the runner logged in as. Also with `StaticTokens`, in PostgreSQL and SQLite.
- `kernoid-db`: the condition `holds` (a list column contains a value).
- **Privacy in programs that build kernoid in:** `Embedded::start_with(config, Program, shutdown)`. `Program` takes the program's
  jobs and a `Holder` for each of its stores; exports, erasures and the deletion of accounts and tenants then run over
  kernoid's data and the program's. A program that keeps nothing about people says so (`without_personal_data`). With
  neither, as with `start` and `start_with_jobs`, privacy stays off as before, and the log says so.
- `Embedded::router_with(program, transfers)` (and `kernoid_server::router_with`): routes for large or long requests, with all
  layers but the bounds of 2 MiB and 30 seconds, which the program sets; requests without credentials keep them.
- **ACME in programs that build kernoid in:** `Embedded` honours `[http.acme]` – orders, renews, answers the CA –,
  `Embedded::certificates` has the certificates for a listener of the program's own, `Embedded::serve` serves with
  them. **Upgrading:** a program whose configuration has `[http.acme]`, which was ignored so far, now listens on
  `http.acme.http_listen` (port 80) and orders certificates; take the table out where that is not wanted.
- `kernoid_config::serve::gate`: what one address may ask of a program on the internet – requests, the size, time and memory
  of bodies –, so far private to `kernoid-relay`.
- `kernoid_relay::node::InProcess`: a node reaches a relay in the same process without a port; `node::OnlyInProcess`: only that process
  founds spaces there.
- NixOS: `kernoid-owner` runs commands as the owner of the database (`kernoid-owner keys rewrap`).
- Documentation: how to run the owner's commands with Compose, NixOS and Kubernetes, how to go back to the version before,
  backing up with Compose, and what an order of backups does not cover.
- App kit: an app that works without an account can leave the login out of its bars (`runKernoidApp(…, offersLogin:
  false)`); the settings of the device – the appearance – stand in its place. `KernoidApp.signIn(context)` offers the
  login elsewhere. Without either, nothing changes (KPR 0008, 19).
- App kit: `KTokens.accentSmall`, the colour of text and icons in the accent, for a brand whose accent is hard to read at
  that size. It is the accent unless a brand sets it (KPR 0008, 20).

### Changed

- **The session ends with the one at the SAML provider:** if the assertion carries `SessionNotOnOrAfter`, kernoid's session
  ends then at the latest – with an account registered instead of a proposed link, too. Without it, all is as before.
- **Refusals of the relay say why in a fixed `code`** (KPR 0012, 5) beside the text: `removed`, `clock` with the relay's
  time, `deactivated`, `not_allowed`, `generation` with the latest one, `full`, `too_large`, `again`. Devices go by it
  instead of by the text, also in browsers and behind proxies that hide the answer's `Date`. Old devices and old relays
  work with new ones as before. In `kernoid-spaces` a refusal is now `SyncError::Refused` with status, `RefusalCode` and
  text; it was `SyncError::Relay` with all in one text.
- `POST /v1/idp-logins` answers with an address of kernoid (`/idp/start?login=…`), not of the provider.
- Link proposals (REST, GraphQL, `@kernoid/sdk`) have the field `own`: started on the account's own page, to be confirmed
  with that session (`POST /v1/idp-logins/link`).
- `kernoid_passport::ldap::Settings` has the field `recheck`.
- **`kernoid_auth::sessions::Sessions`:** `put`, `remove` and `remove_logins` return `Result<_, Unavailable>`. A login whose
  session cannot be stored ends with `503` instead of leading back to the login for ever; the browser's earlier session
  ends with the new login.
- **Resetting an account's second factors ends its sessions**, in the same step.
- **Deactivating a tenant, or changing whether it requires a second factor,** needs every permission its accounts hold at
  the instance, as removing it does.
- **SMTP answers** (9.2, 9.4): a message some recipients have and others cannot have is accepted, and the sender gets a bounce for
  the others – if SPF confirms the sender and the mail is not junk; otherwise it is refused (`452`, `552` or `550`). `RCPT TO` is
  answered `452 4.2.2` when the size declared with `SIZE` does not fit, and for a group none of whose members has room.
  Bounces carry the status code of the failure.
- **JMAP: `$deleted` is no keyword any more** (KPR 0002, 11.1): emails marked by IMAP programs are shown without it, and
  setting or removing it is refused with `invalidProperties`.
- **Only an invitation that names the account enters its calendar by itself** (KPR 0004, 7): one of its addresses, aliases
  included, the shared mailbox it was delivered to, or a group the account is a member of. Forwarded invitations, those of
  mailing lists elsewhere and unasked-for ones stay emails, from outside as within the installation. Updates and
  cancellations of what is in the calendar are applied as before.
- **Web app: the event of an email is shown with it, and "Add to my calendar" adds it.** Nobody is told, and nobody becomes an
  attendee by it. An event that names the reader as its organizer, but is not in the calendar, is added without its
  participants. Not for end-to-end encrypted emails, and not into encrypted calendars.
- Web app: who forwards an email about an event they organize is told that this invites nobody, and can open the event to add
  people to it.
- Web app: somebody else's event one is not invited to can be deleted from the calendar; nobody is told.
- A scheduled change (CalDAV, or JMAP with `sendSchedulingMessages`) that makes the account the organizer of somebody else's
  event it is not invited to is refused.
- `kernoid-groupware`: `prune_notifications` and `prune_task_notifications` are methods of `Groupware`;
  `set_calendar_dead_properties` and `set_addressbook_dead_properties` are now `dead_properties` of `CalendarUpdate` and
  `AddressBookUpdate`; `collection_keys` and `set_collection_keys` take the account.
- **WebDAV's `DELETE` moves into the trash** (KPR 0005, 9) – of the store the file lies in, in one's own store too, where it
  was gone for good; in the folder Trash it deletes for good. What lies in the trash still counts against the quota,
  so deleting files makes room only once the trash is emptied. Directories that `MOVE` and `COPY` replace
  (`Overwrite: T`) go there as well instead of being destroyed.
- **WebDAV: a file moved or copied onto another is saved into it** (KPR 0005, 9), as `PUT` does: the file replaced keeps its
  id, links, sharing, locks and versions, and its content becomes a version instead of being destroyed. That is how many
  programs save. It takes the right to write to the file, not to delete it. A file moved that has earlier versions or links of
  its own goes into the trash with them. JMAP's `onExists: "replace"` still destroys; `kernoid-files` has `OnExists::Keep`.
- **Room for uploads** (KPR 0005, 5; migrations 0196 and 0203): what one person uploads to an account takes together at most
  four times the largest upload, and 1 GiB at least; their oldest go first, except what a file took of them. Nothing limited them before, and one `Blob/upload` could make
  many large ones. What fails is garbage at once, what is cut off within an hour.
- `[blob] kind = "database"` takes objects up to 64 MiB instead of 4: originals of the relay, which come in parts of up to
  16 MiB, were refused.
- `kernoid keys status` counts everything the main key seals, kind by kind.
- In the crates: `Identity::admin_set_file_access` and `admin_remove_file_access` take what tells the file store
  (`Files::touching`), `BlobError` and `ObjectError` say `Service` for a bucket that is not there, `FilesError::TooMany`
  is new.
- `kernoid-platform` (`jobs`): `NewJob`, `JobView`, `LogView` and `ResultView` have new fields; a log's `seq` is a position
  across attempts. `kernoid-runner`: the client's calls name the attempt.
- `kernoid-platform` (`notify`): `NotifyError::Mandatory`, `Effective::required`.
- `kernoid-accounts`: `admin_change_login_policy` with `LoginPolicyUpdate` replaces `admin_set_login_policy`.
  `kernoid-passport`: `change_identity_provider_in_part` and `admin_change_identity_provider` with `IdpUpdate`.
- **Behind a trusted proxy only `X-Forwarded-*` counts by default**, `Forwarded` only with
  `http.forwarded_headers = "forwarded"` (`KERNOID__HTTP__FORWARDED_HEADERS`, for the relay by itself
  `KERNOID_RELAY__HTTP__FORWARDED_HEADERS`). **Upgrading:** whoever runs a proxy that sets only `Forwarded` must set this
  before the new version starts. Without it every client has the proxy's address – limits count them all as one, and logs
  and sessions name the proxy –, and the host is the one the proxy connects with: if that is not the instance's domain,
  every request is answered `404`. kernoid warns of it once in its log. With a proxy that sets `X-Forwarded-*` (Caddy,
  nginx, Traefik, HAProxy as usually configured) nothing is to be done.
- The Kubernetes example no longer trusts the forwarded headers of the whole network `10.0.0.0/8`: it asks for the network
  of the ingress controller, and shows a NetworkPolicy.
- Containers and pods get 45 seconds to stop: kernoid lets running requests finish for 30.
- `kernoid-relay` answers `too many large requests at once: try again` (503) where it said that the relay is busy.
- Crates: `kernoid_config::Config::modules` is of the type `Modules`, which dereferences to the map it was;
  `kernoid_server::jobs::stores::privacy` takes the `Privacy` it works with.
- `kernoid-client`: `Error::Refused` and `sync::Folder::confirm`; `Email::claimed_from`; `mail::move_from` and
  `mail::remove_from` beside `move_all` and `destroy_all`; `E2e` is `Clone`.
- `kernoid-client`: `files::to_trash` says what became of a file (`Trashed`), `files::trashes_unseen` whether the server
  finds a trash the account does not see. `kernoid_bridge`: `trashFile`, `FileStore.trashesUnseen`.
- `kernoid_bridge`: `sendDraft` takes `plain` and returns `Sending`; `moveEmails` and `destroyEmails` take the mailbox the
  emails are shown in (`fromId`); `Email.claimedFrom`.
- `kernoid_shell`: the shell calls `KFeature.signingOutOf(account)`, which by default calls `signingOut()`.
- Terminal app: the store of vaults on spaces is named by a hash of server and address, and so is its key's entry in the
  key store. *Upgrading:* the store of a version before is taken over at the first use, with its key.

### Fixed

- The token endpoint needs one database connection at a time; many logins at once could wait for each other until the
  pool's timeout.
- A refresh for fewer `scope`s no longer takes the others from the next refresh token (RFC 6749, 6).
- A confirmed device code expires with its time, too (`expired_token`).
- `/oauth/v2/authorize` takes `POST` (OpenID Connect Core 3.1.2.1).
- LDAP: names with a comma or hex pairs in a DN are found (RFC 4514); an unknown critical control is answered
  `unavailableCriticalExtension`.
- Credentials: if issuing fails, the access token or the approved request is not used up.
- **Sessions end with the password they began with,** in the same transaction; a login under way with the old password gets
  none. The same for deactivating an account and resetting its second factors.
- **SCIM lists people only,** without drives, shared mailboxes, service accounts and removed accounts; `totalResults` is
  right beyond the last page. A user or group is created whole or not at all, one with `active: false` never active in
  between. Usernames, `emails` and filters follow KPR 0023, 3.
- **Changing one's password** works also where the tenant's rules do not take the address shown as a login name, and nobody
  else can block it by failing to log in.
- **An account registered** is created in one step, by the rules that hold when the code is entered.
- **Reactivating a restricted account** changes nothing when it is refused.
- **A username or contact address taken at the same moment** is a conflict (`409`), not `503`.
- **A role whose last holder was erased** can be deleted.
- **A project role given while the project's grant or the role is taken away** no longer remains; one of the two is refused.
- **A late first answer** no longer replaces the one kept for an idempotency key that another request took over.
- **IMAP: expunging a mailbox no longer destroys copies in another** (KPR 0002, 11.2; migration 0180). `\Deleted` was kept
  per email, so that after moving by `COPY`, `STORE +FLAGS \Deleted` and `EXPUNGE` – as programs without `MOVE` do – the copy
  was marked too, and the next `EXPUNGE` or `CLOSE` of its mailbox destroyed it for good. The mark now belongs to the email in
  one mailbox, and copies never carry it.
- **No mail is lost on its way** (9.4, 10.2, 11.1; migration 0181):
  - a mail to oneself arrives in the inbox; the copy in Sent made it look like a duplicate;
  - a held submission goes to the recipients that are left when one is gone, and waits when storage fails – it went to nobody;
  - a Sieve `redirect` that could not be queued fails the delivery, which is tried again; the message was gone. Nor is it sent
    on once more with every try;
  - bounces reach whoever sent the message: also of mail sent as a group, and of mail a script sent on; and a bounce that
    could not be stored is made again until it is;
  - one full mailbox no longer keeps a message from the recipients after it;
  - a queue worker renews its lease, so that a slow delivery is not done twice; a slow server no longer holds up mail for
    others.
- **Messages that could never be stored are** (4; migration 0182): with more words than a `tsvector` holds, with NUL in subject
  or text, with very long `Message-ID` or `References`, or sorted by a script into a mailbox that cannot exist. They were
  answered `451` until the sender gave up.
- **End-to-end encryption of mail stored before** goes on past an email it cannot read (KPR 0006).
- **SMTP:** replies of other servers in another character set than UTF-8 are read; a server that offers `STARTTLS` and refuses
  it gets the message in plain text, as without `STARTTLS`; `<postmaster>` without a domain is taken; sender and recipient
  addresses may have a local part of up to 255 bytes; after a message that was too large, the transaction is over.
- **DKIM:** a new key gets a selector that was never used, also when older keys were removed; changing keys could run for ever.
- **IMAP:** `STORE` with `UNCHANGEDSINCE` no longer overwrites a change made at the same moment.
- **An organizer's update keeps what is the attendee's own:** `CLASS`, `TRANSP`, `CATEGORIES` and alarms – a private event
  became public to guests of the calendar. New invitations come without the sender's alarms, and unanswered.
- Answers and cancellations older than what is stored (`SEQUENCE`, then `DTSTAMP`) are not applied, nor answers to
  instances a series does not have.
- CalDAV `expand` gives all-day events their own dates; in time zones east of UTC they were a day early.
- An event is not replaced by a task with the same `UID`, nor the other way round; it stayed in the index as what it was.
- Notifications of scheduling and tasks that are removed for their age or number are told by `*/changes`.
- CalDAV and CardDAV: `If-Match` and `If-None-Match` take lists of tags, and `If-Match: *` needs something there.
- `PROPPATCH` refuses protected properties (`cannot-modify-protected-property`) and changes all or nothing; it answered 200
  and changed nothing.
- `onSuccessUpdateEmail` and `onSuccessDestroyEmail` find the email by its submission, and only of submissions made or
  canceled in the same call; ids of others were taken for those of emails.
- `Blob/upload` refuses a range whose offset and length overflow.
- Alerts of tasks are looked up on one database connection; several workers with a small pool could wait for each other.
- **Changing the main key** (KPR 0001, 6): `kernoid keys rewrap` sealed tenant keys, signing keys and the secrets of webhooks and
  privacy again, but not those of authenticator apps, DKIM, identity providers, SAML, digital credentials, ACME, TLS, Web Push
  and notices without a tenant, nor the list of erased subjects – and `keys status` said nothing was left. Removing the old
  key then made them unreadable. Both now work through one list of everything the main key seals. Whoever changed
  the main key before: put the old one back into `previous_main_keys` and run `kernoid keys rewrap` again.
- Commands of the owner (`keys rewrap`, `privacy bring-back`) end with a clear message where `database.migrate_url` is
  missing.
- **WebDAV `COPY` and `MOVE` are one change:** onto itself or a directory above it is refused instead of destroying the
  source; an overwritten target goes only when the copy is there; a move between stores loses nothing written meanwhile
  and keeps the metadata; rights and quota are checked before the content is stored; a directory with a vault one cannot see is not
  deleted; the names of stores no longer depend on the order of the list.
- `FileNode/changes` tells the children of a directory moved out of or into a share, and asks for a new start when the
  journal was cut while it was read.
- The changes of mail, calendars, contacts and tasks ask for a new start, too, when the journal was cut while it was read.
- **After a restore with `pg_dump`** webhooks and other followers of the events went on behind everything that happened since the backup, or stood
  still: `kernoid migrate` numbers restored events anew, and followers refuse to run before.
- **Uploads longer than an hour** failed at their end, because their first parts were already garbage.
- **Malware scans:** a stored file whose content cannot be read no longer stops the scan of all others; it is noted and
  tried again.
- Text files whose content could not be read for a moment are indexed later instead of never.
- The retention of a trash also clears directories with more than 10,000 nodes, in parts.
- An object that cannot be deleted no longer keeps all others from being deleted; S3's answer that the bucket is missing
  counts as a failure.
- Changes made while the connection for announcements was lost are noticed when it is back.
- Content of a tenant whose key was not at hand could hold up every connection to PostgreSQL until they timed out, when much was
  written at once.
- A grant on files and its entry in the journal are one transaction.
- `kernoid-blob`: storing an original again mends one that was cut off.
- Downloads: a reversed range and a range of an empty file get the whole.
- Spaces: a new generation of a stream that breaks off – the network, the program – goes on where it stopped. The key is
  kept before the relay hears of it; before, a lost answer left a stream nobody could write to, and a break after it one
  other devices could not open. Streams locked that way before stay so.
- Spaces: what is written while another device renews a stream, or while the relay is full or too slow (403, 408, 413),
  waits in the outbox instead of being given up. `Streams::delayed` names what waits and why. (An original put without a
  store of originals, `Streams::with_blobs`, is sent at once as before and refused at once.)
- Spaces: more than 1000 streams synchronise, and a synchronisation reads streams of more than 1000 records to their end.
- Spaces: a wrong clock is reported as one, not as having been removed from the space; neither is the 401 of a proxy. A vault is no longer forgotten
  while something written in it was not sent; it is sent once the device is in again.
- Spaces: `join`, `recover` and `add_person` keep keys and codes before they send, and go on after a break. A recovery
  code is kept until a device came in with it (`Streams::recovery_codes`), so that changing the level of several members
  leaves nobody without one.
- Spaces among peers: an invitation is used up only together with the device it adds.
- The sealed store of vaults is written to the disk before it takes the old one's place; the steps of a store's upgrade are
  one transaction.
- The relay's answers hold at most about 64 MiB of records; the rest follows with the next request.
- The relay quota of a tenant counts rosters, streams and generations, too, and is kept in the transaction that writes.
- A JSON Web Key with `alg` `Ed25519` verifies tokens signed as `EdDSA`, and the other way round.
- `kernoid-runner`: heartbeats go on until the last result is uploaded, so that a long upload no longer loses the job; a
  process that keeps the output open does not hold up the end; lines without an end are cut at 16 KiB; `SIGTERM` ends the
  runner and gives its jobs back.
- **Logs and results of a job's second attempt** were lost or mixed with the first's. They are kept per attempt, and an
  overwritten result has the hash and size of its new bytes.
- **The queue on a device** (`kernoid-jobs` on SQLite) stood still after a retry whose dedupe key was taken again; it now does what
  PostgreSQL does. A worker no longer asks every 10 ms for a due job it cannot have.
- **Cron:** a step over all days (`*/2` in the field of days or weekdays) counted as a restriction when both day fields were
  given; now both have to hold, as crontab has it, and a step beyond the field ends instead of running over. **Schedules
  that combine the two run at other times.**
- **ACME:** ten or more domains for local use (`*.localhost`, `.test` …) kept every other domain from getting a certificate.
- **Web Push** is tried again when the push service cannot be reached or answers 408, 429 or 5xx (KPR 0019, 10.2).
- A missing file under `/assets/` of the web app and the login page is 404 and not cached; it was the page, kept for a
  year under the file's name.
- Mail of a kind the tenant made mandatory carries no unsubscribe link, and an old link says that nothing changed.
- Changes of an identity provider or of the login policy made at the same time keep each other.
- A question of access at a revision that is pruned while it is answered is refused instead of answered wrongly.
- **`kernoid migrate` waits for the object storage** – up to two minutes –, which it has needed since 0.10.0. The Compose files
  and the NixOS module start it after Garage; a first `docker compose up` could fail there.
- **Kubernetes operator:** a migration or first set-up that failed can be corrected in the `Kernoid`: any change of what the
  Job runs makes a new Job, where only a new image did. The Jobs have the `volumes` and `volumeMounts` of the
  `Kernoid`, so that a CA certificate from a volume works there, too. What keeps the operator from going on is in the
  condition `Ready` (`Error`, `NameTaken`), not only in its log. It neither removes nor takes over a Deployment, Service or
  Ingress of the same name that it did not make. **Upgrading:** apply `deploy/kubernetes/operator.yaml` or the chart of this
  version; a first set-up that is done is not repeated, and a migration runs with the next image.
- Settings from environment variables that are text take the value as it is: a password of digits only, `true` or a date was
  an error (`invalid type: integer`). In the tables of modules such a value still needs quotes of its own.
- NixOS: `openFirewall` and the capability for low ports know the port of `[http.acme]`.
- The client's scheme is HTTPS for a listener with certificates from ACME alone, without `http.tls`.
- Folder sync: a folder that is missing, not mounted, another one or empty no longer counts as "everything deleted": the
  round is refused until the person says whether the files were deleted or are to be fetched again. Folders in step
  before the upgrade are taken over when something they held is still there; a mark `.kernoid-folder` appears in them.
- Folder sync: what is changed here during a round is no longer overwritten; names differing only in case or in how
  letters are composed no longer replace each other; an interrupted round, or a folder that already holds the files,
  makes no conflict copies of files that are the same; what others change during a round is fetched in the next one; a
  folder replaced by a file, and a file by a folder, keep what changed; long names and files that vanish during the scan
  no longer stop a round.
- Folder sync, app, web app and terminal app: what is deleted in a folder somebody shared goes into the owner's trash, also
  where that does not show, and is no longer destroyed for the owner. Without the right to delete, or with an older
  server, a folder kept in step leaves it at kernoid and the round says so; the apps ask before anything goes for good.
- JMAP: `FileNode/get` gives the `role` of a directory that shows only for what is in it, so that clients know the trash of a
  store of others; a folder kept in step no longer fetches it.
- Folder sync in the app: one folder that fails no longer keeps the others from being synced.
- Explorer: a deletion at kernoid no longer takes along files changed or made here and not uploaded yet.
- Finder, Files app and Explorer: what is deleted in a share goes into the owner's trash; what cannot is not deleted.
- The app no longer waits for a round of folder sync, an upload or a download of a vault with everything that needs the
  end-to-end key.
- The app sends a message unencrypted only if it showed that, or after asking; an unsent message is discarded only after
  asking.
- SDK, app and terminal app: emptying a mailbox, moving and deleting concern the mailbox shown; mail that is in others stays there.
- SDK and app: changing a contact keeps labels, further values and what other programs wrote; changing an event keeps
  the answers, names and roles of those invited.
- SDK: only `invalid_grant` ends a kept login, not every error a token endpoint answers with.
- App: days in the calendar begin at midnight across changes of the clock.
- App: the store of vaults of the system's file manager is made anew only when it is sealed under another key, not on
  every error.
- **Web app, contacts**: saving a contact kept only its first email, phone, organization and note, without their labels.
  What the form does not show stays, in encrypted address books and when it is moved to another one – of another
  account, too. Pressing Save twice makes one contact.
- **Web app, calendar**: saving an event with participants reset everybody's answer. "All events of the series" saved title,
  place, description and participants of the one event into all of them, and lost the times typed; the form now shows the
  series, with what was typed. An end before the start is refused. On the day the clock is changed events lie at their time.
- **Web app, files**: files still uploading went to the folder opened meanwhile – unencrypted, if they were for a vault –, and
  could replace a file of the same name there. An open vault is left when another store is chosen, and one that did not
  open is tried again without loading the page anew.
- **Web app, sharing**: the dialog for folders could be saved before it had loaded with whom the folder is shared, and took it
  from all of them. Whom the server does not tell of stays, for calendars, task lists and address books too, and so do
  rights another program gave while the level is not changed.
- **Web app, mail**: moving, deleting and emptying take an email out of the mailbox shown only; in others it stays. All
  emails of a mailbox or a search can be reached ("Show more"), not the newest 100 alone. Closing the writing window,
  reloading or going elsewhere asks before what is written is lost.
- **Web app**: changes arrive again after the server was away or started anew. A dialog does not close when a selection made with
  the mouse ends beside it. An email is notified of once; logging out ends Web Push for the browser. Decrypted files and
  exported keys do not stay in memory after they were saved.
- Terminal app: the store of vaults is never deleted when it does not open: read errors are shown, and a store the key
  does not fit is set aside. Two addresses such as `a.b@…` and `a-b@…` no longer share one file.
- Terminal app: what was written is kept when the editor ends with an error.
- TypeScript SDK: an error page or an empty answer at the token endpoint is an `OidcError` (`http_<status>`,
  `invalid_response`), not a `SyntaxError`.

## [0.10.0] – 2026-12-23

**Upgrading:** run `kernoid migrate` (migrations 0114 to 0170; from 0.9.0 also 0113, see 0.9.1). Migration 0117 stops, and changes
nothing, while the relay still holds spaces of its first protocol (below): it names them with the commands that remove
them, to be run with kernoid 0.9.
**Behind a reverse proxy, name it in `http.trusted_proxies`:** requests without a login are now bounded per client address
(below), and a proxy kernoid does not know makes all clients one.
**Set a rule for the new service `calendars`, or grant it alone, only once every process runs the new version:** 0.9 cannot
read either. Nothing else about services needs care while both run.

### Added

- **Attachments of events and tasks, pictures of contacts** (KPR 0004, 20; migration 0170): `links` and `media` take a
  `blobId` over JMAP – an upload, a file, a part of an email –, also for one instance of a series. The content is kept with the
  object, counts towards the quota of the account it is in, is open to whoever may read the object and to nobody else,
  and is gone with the last object that names it. At most 20 per object, each up to `maxSizeUpload`, pictures up to 5 MiB.
  Invitations to accounts of the installation bring them along; to people elsewhere they go in the message, up to 5 MiB in
  all – more is refused. Encrypted collections take none yet. Exports have them in the file – over HTTP up to 64 MiB, or
  `attachments=false` –, a person's archive as files; imports and invitations with contents that made them too large are taken.
  CalDAV gives attachments out by an address that works with the same login, CardDAV pictures in the contact, and neither
  loses one when a program writes the object back; a `PUT` may be up to 8 MiB with a file in it, of which the text is 1 MiB.
  The SDKs have both typed; in Rust `kernoid_client::attachments` attaches, removes and sets a contact's photo, and what is
  written to a file or into another account has its attachments in it.
- **`Blob/copy`** (RFC 8620, 6.3): blobs one may read in one account become uploads of another without passing through the
  client; the web app moves events with attachments with it. In Rust `Client::copy_blobs`, typed in `@kernoid/sdk`. A
  request with it or with `Blob/upload` has the time of a transfer, no longer 30 seconds.
- **Imports as large as exports** (KPR 0024, 4): `POST …/collections/{collection}/import` and `…/mailboxes/{mailbox}/mbox`
  take up to 128 MiB instead of 2, with contents above 8 MiB in an object; whether the caller may is settled before the
  file is read. Over 2 MiB a tenant has one at a time (`429`) and the process works on one at a time; the memory for one is
  about eight times its size. Large address books are imported without reading all contacts again for each.
- **`calendars` is an account's service of its own** (KPR 0003, 4; migration 0152) beside `mail` and `files`: calendars, tasks
  and contacts, for people without a mailbox too – who registered with an address from elsewhere or came through a provider.
  A tenant gives it to everybody with the rule `calendars: all`. Who has or gets mail keeps calendars as before: by default
  they go with it (`with_mail`), also when `mail` is granted or revoked; with a rule of their own the two are apart. Without
  mail there are no invitations: JMAP refuses a change that would send one with `noSupportedScheduleMethods`. Emails for
  reminders and notices reach people without a mailbox here at the address they confirmed. An installation with calendars
  but `services.mail = false` treats all its accounts so, whatever services they have. The web app, `kernoid-client` and
  what builds on it ask for invitations only where the account has mail, and say so where nobody can be invited
  (`can_invite`; `canInvite` in both SDKs). Over CalDAV and CardDAV such people are found and shared with by that address
  too, as over JMAP; service accounts are no longer among JMAP's principals.
- **A relay by itself, ready to run** (KPR 0012, 14; KPR 0025, 2): the program `kernoid-relay` keeps the end-to-end
  encrypted spaces of the programs one names in one file of SQLite – or in PostgreSQL –, without accounts and object
  storage. Holders of a founding key found spaces, or anyone, or nobody; with limits of storage, requests, connections and memory, backups
  while it runs, and TLS. `cargo install kernoid-relay --locked --no-default-features --features program`, the image
  `ghcr.io/kernoid/kernoid-relay`, a Nix package and NixOS module, or `kernoid relay-alone` with the same commands. New page
  [A relay by itself](https://kernoid.dev/relay/). For programs with a relay of their own: `Relay::with_space_quota`,
  `with_max_spaces` and `remove_expired_requests`, `Founders::refusal`, and `SqliteDb::backup` in `kernoid-db`.
- **Deleting accounts and tenants for good** (KPR 0024, 4; migration 0150): `DELETE /v1/accounts/{id}`,
  `/v1/service-accounts/{id}` and `/v1/instance/tenants/{id}`, GraphQL `removeAccount`, `removeServiceAccount`,
  `removeTenant`, `kernoid account remove` and `kernoid tenant remove`. Only what is deactivated can be deleted, and not
  while a hold covers it; addresses, names and domains are free at once, and what was kept is erased right after through
  every store. Webhooks of the instance hear `tenant.removed`.
- **Erasing a person reaches everything** (KPR 0020; migration 0130): mail, calendars, tasks and contacts, files, encrypted
  spaces, notifications and push subscriptions as well as the account, with their objects in object storage – and again
  after an old backup was restored. What lies in the stores of others stays: drives, shared mailboxes, other people's
  mail, files and calendars. Exports have all of it in open formats and are written piece by piece.
- **Privacy over the API** in REST (`/v1/privacy/…`, `/v1/account/privacy/…`), GraphQL and `kernoid privacy`: requests
  to export, erase, restrict and release, holds, retention, periods and consents, with the new permission
  `privacy.manage` (`tenant_admin` has it), for service accounts too; people ask for their own export and erasure – the
  latter unless their tenant switches it off (`/v1/privacy/own-requests`, migration 0151). New page
  [Privacy](https://kernoid.dev/privacy/). Like limits, all of it follows the conventions of the administration API:
  everything listed can be read by itself, changes take `If-Match`, and problems name the member at fault.
- **Limits** (KPR 0021), counted correctly over all processes, with the defaults of the new section `[limits]`: an account
  sends to at most 2,000 recipients a day (SMTP `451 4.7.1`, JMAP `rateLimit`); after 50 refused recipients in an hour its
  sending is blocked for an hour, doubling up to a day; a public link takes 500 files an hour; a client address asks 10
  times a second without a login, 600 at once (`429` with `Retry-After`). Tenants set their own limits up to these and
  stop an account's sending: `/v1/limits`, GraphQL, `kernoid limits`. The building block is the feature `limits` of
  `kernoid-platform`, for PostgreSQL and SQLite.
- **`kernoid_sdk`, the Flutter SDK, for apps by anyone** (`kit/flutter/kernoid_sdk`, MIT, on pub.dev from this
  release), with the parts and names of the TypeScript one: `AppLogin` – login in the system's browser on Android, iOS,
  Linux, macOS, Windows and the web, kept in the system's key store –, `JmapClient` with `sync` and `listen`, and a
  kernoid in memory for an app's tests. Dart alone, nothing native to build. It comes with the same to-do app. The app
  kit's packages do not change.
- **Attachments in the web app** (KPR 0004, 20): events and tasks show what is attached to them, take files by choosing or
  dropping them, and lose them again; also one event of a series alone. An event moved to a calendar of another account takes
  its files along. A contact's picture is shown, set and removed. Encrypted collections do not offer it and say why.
- **Tasks in the web app** (KPR 0004): lists, one's own and shared ones, with everything the tasks of kernoid have,
  end-to-end encrypted lists among it; reminders on the page, through the browser and by email.
- **Notifications in the web app** (KPR 0019, 5): the inbox behind a bell, and on the account page how one hears of each
  kind. The service worker shows notices and reminders too; subscriptions made earlier are extended at the next visit.
- **Kinds of notices have a readable title** (KPR 0019, 1.1): a program may declare `title` by language (`POST
  /v1/notify/kinds`, GraphQL, `KindSpec`), which people choose the kind by; kernoid's own kinds have one. In Rust,
  `KindSpec` has the new field `title`, and `kernoid_client::notifications::Kind` has `titles` and `title(language)`.
- The web app **shares calendars and address books**, and hands over the key of an encrypted calendar, task list or address
  book when it shares one (KPR 0006, 7), to the members of a group too; taking someone out removes their key.
- Dialogs of the web app keep the keyboard: it starts in the dialog and goes round in it, Escape closes it, and
  afterwards it is where it was. The messages of a webhook's deliveries fit a phone.
- The web app tells what the server refused in the person's language, by the type of the problem (KPR 0024, 10.5) or JMAP
  error, with the server's own words beside it where they say more.
- The web app shows private events in shared calendars as busy instead of as events without a subject.
- **One's own data in the web app** (KPR 0020), on the account page: a copy of it as an archive, erasing the account where
  the tenant allows it, one's requests with their state, and consents.
- **Privacy in the web app's administration** (KPR 0020): requests with their periods, records of erasures, holds,
  retention, consent texts, and whether people may ask for their own erasure. Deactivated accounts, service accounts and
  tenants can be deleted for good there, and team folders – each after typing its name.
- **Webhooks in the web app's administration** (KPR 0024, 3), of the tenant and of the instance: adding, changing and
  pausing them, new secrets, a test, and the log of deliveries with sending again.
- One's own events and tasks can be made private in the web app's dialogs: whom one shares the calendar or list with sees
  only when they are, or nothing (KPR 0004, 9.1).
- The web app asks before it deletes something in a dialog of its own instead of the browser's: with what follows from a
  yes, a button that says what it does, and the keyboard on Cancel.
- **Tasks in the app kit:** the Flutter package `kernoid_tasks` (`TasksFeature`) – task lists, shared ones too, tasks added in
  one line, ticked off with what is below them – which a note offers to undo –, subtasks, due dates, priorities, repetitions, moving to another list, and
  reminders while the app is open. Below it `Kernoid.taskLists`,
  `tasks` … in `kernoid_bridge`, `AccountEvents` in `kernoid_shell` (one connection for what the server tells, to all
  pages; `Kernoid.watch` also tells of a connection that is back and of reminders), and in `kernoid_client::tasks` the
  form of a task (`TaskForm`), `current` – of a series the instance to do and the one done last –, `move_to` and the
  management of lists; `push::listen_with_alerts` hears `TaskAlert`.
- **Tasks in the terminal app** (KPR 0004), its fifth area: what is due today over all lists, each list, one's own,
  shared and end-to-end encrypted ones; adding, ticking off, subtasks, moving, series, privacy, and managing lists;
  reminders while the app is open. `!` lists notices (KPR 0019). The help shows the area one is in first.
- The terminal app forwards the attachments of end-to-end encrypted emails, and opens drafts to go on writing them
  (`e`), encrypted ones too. What is of an encrypted email – the text quoted, the attachments – leaves unencrypted only
  after a question of its own, which `Enter` answers with no.
- **Encrypted calendars and address books in the terminal app** (KPR 0006, 7): read, written and made with the account's
  key unlocked (`K`), one event of a series on its own too. The Rust SDK:
  `contacts::sealed`, and in `calendars::sealed` `update_instance`, `destroy_instance` and `raw_event`; all-day events of
  encrypted calendars start on their day in every time zone.
- The Rust SDK opens a draft for changing (`mail::draft`).
- **Encrypted task lists and calendars in the app kit** (KPR 0006, 7): read and written with the account's key unlocked;
  without it the page says why, and unlocks. Encrypted lists are made, renamed and deleted there; encrypted calendars
  are made in the web app or the terminal app; one event of a series changes on its own too. What the web app stores, the app reads, and the
  other way round. `Kernoid.createTaskList` takes `encrypted`; `TaskList` and `Calendar` have `encrypted` and `shut`; in
  the Rust SDK `tasks::sealed`, `calendars::sealed` and `E2e::sealed_entries`, `add_sealed` ….
- **Encrypted address books in the app kit**, read, searched and written like encrypted calendars. A new contact goes to
  the address book one chooses: `Kernoid.addressBooks`, and `saveContact` takes `bookId`.
- The mail, calendar, contacts and files pages of the app kit show new mail and changes made elsewhere by themselves, as
  the tasks page does (`ChangeListener` in `kernoid_shell`).
- **Notifications in the app kit:** `kernoid_shell` has the inbox of notices behind a bell with the number of unread
  ones – on a phone behind the account –, where they are marked read or unread, deleted and opened: a feature answers
  `KFeature.pageFor` with its page for what a notice is about (tasks and files do), otherwise the notice's link opens in
  the browser. By kind one chooses on the account page how else one hears of them, with a login through the browser.
  Sealed notices are left out. Below it `Kernoid.notices`, `noticeKinds` … in `kernoid_bridge` and
  `kernoid_client::notifications::kinds`; `noticeKinds` takes the language of the kinds' titles.
- Notes in the app kit can offer to do something (`KToastAction`).
- `kernoid_pim::jscalendar::instance_at`, `instance_id` and `instance_parts`: an instance of a series as JMAP shows it.
- Documentation: *Connect your app* – from the registration to push, service accounts and webhooks.
- **`kernoid bootstrap`** (KPR 0024, 7): the first instance, tenant and administrator of an empty installation – and, if
  asked, a service account with `instance_admin` – in one step and one transaction; run again it changes nothing. The
  operator (`spec.bootstrap`, with a Secret for the link and the credentials; its role may now create Secrets) and the
  NixOS module (`services.kernoid.bootstrap`) use it.
- `kernoid_spaces::store::Store::open_sealed`: a device's store whose secrets – seeds, stream keys, events, the outbox –
  are sealed under a key the program keeps in the system's key store; a store kept open until now is sealed the first
  time, and a sealed one is refused without its key (KPR 0012, 10).
- **Fuzzing** of the parsers kernoid writes itself (`fuzz/`, `scripts/fuzz.sh`, weekly in CI), and a few seconds of it
  in every `cargo test`.
- `outbound.trust_proxy` for installations that reach the internet only through a proxy (KPR 0024, 9; see
  `kernoid-http` below).
- `kernoid-blob`: `Blobs::put_verified` and, for async programs, `put_stream_verified` store what was announced – length
  and SHA-256 – or nothing, in memory, a folder and S3, and stop as soon as more comes; `S3Config::public_endpoint`
  gives presigned URLs another address than the program's own (by path or by the bucket's host). kernoid itself hands
  out no presigned URLs and has no setting for it.
- **`kernoid-db`** (kit, MIT; KPR 0025): one way to keep data for every part, with adapters for PostgreSQL and SQLite, one
  for devices and one in memory. Parts declare collections and their versions; existing tables are taken over. Its
  conformance suite is public, for adapters of other databases.
- **Jobs in SQLite.** The queue and the runner protocol of `kernoid-platform` work in PostgreSQL and, with the new feature
  `sqlite`, in SQLite. Programs run `jobs::migrate(&Db::from(pool))` as the owner: it makes the tables or takes over those
  `jobs::MIGRATOR` made and adds an index. `kernoid migrate` does it for kernoid.
- **Notifications in SQLite** (KPR 0019): the feature `notify` of `kernoid-platform` works in PostgreSQL and, with `sqlite`, in SQLite.
  `Notify::send_now` sends in a transaction of its own, `Notify::listen` hears whose inbox changed.
- **Privacy and retention in SQLite, and without kernoid** (KPR 0020, 4.5): the feature `privacy` of `kernoid-platform` works in
  PostgreSQL and, with `sqlite`, in SQLite. `Privacy::alone` gives a program without kernoid the same requests, holds, rules,
  consents and exports, with a log of its own in place of the event store and any object storage of `kernoid-blob`.
- **Holds on single objects** (KPR 0020, 5.2; REST and GraphQL `object`, `kernoid privacy hold --object`): an email, thread,
  mailbox, file, folder, vault, calendar, task list, address book, an entry of one, or a space. An erasure holds back the
  kind the object is of, and the retention of trash and junk passes over it.
  The administration of the web app sets them by an id or a link. The kind is kept with the hold and shown (`object_kind`,
  `objectKind`; migration 0161; null for holds set before); name and owner are not.
- **What a hold covers can no longer be deleted for good by people and programs** (KPR 0020, 5.3; migration 0160): JMAP answers
  `forbidden`, DAV 403, IMAP `NO`, POP3 `-ERR`, each saying that a hold is in force. The trash stays usable; every version
  of a held file is kept. Before, a hold stopped erasures and retention only. A hold on spaces keeps the space of a
  deleted vault.
- **`kernoid privacy bring-back`** keeps one erased person or deleted tenant when a backup is restored, instead of removing
  the whole list; `scripts/restore-check.sh` tries both with the real binary.
- Requests about privacy say whether they can be withdrawn (`can_withdraw`), and `GET /v1/account/privacy` how long an erasure
  could be (`grace_days`).
- **Devices without a server** (KPR 0012, 16 to 22): the devices of a space exchange it directly, at configured
  addresses – in a local network or a VPN – over mutual TLS 1.3 with the post-quantum key exchange, each proving a key of the
  roster; `kernoid_spaces::peer` (the feature `peer`). New among them: a roster that may fork and is resolved by rule,
  with no removal lost, and stream keys that need no order. Such a space cannot be brought to a relay. **None of this
  has been reviewed independently.**
- A vault's `version` events name the version they were made from and the content's hash, entries in the trash the version
  that was seen; a file changed elsewhere while it was put into the trash is not in it.
- **Programs that administer** (KPR 0024, 6; migration 0115): a service account asks for the scope `urn:kernoid:admin` –
  alone, without a project – and gets a token (`ksa1.…`, 15 minutes, no refresh token) for the administration API in REST
  and GraphQL and for nothing else. What it may do are the account's tenant and instance roles at each request; losing a
  role, being deactivated or losing the secret ends it at once. `urn:kernoid:admin:tenant:<id>` and
  `urn:kernoid:admin:permission:<permission>` restrict a token further. Service accounts may hold instance roles if every
  secret of theirs expires within a year; they are exempt from the second factor of a tenant's people and do not count
  as its last administrators. Introspection and revocation know these tokens.
- **Introspection of service accounts' project tokens:** for a confidential application of the project, with the roles as
  they are now; inactive once the account is deactivated.
- **The administration API is complete** in REST, GraphQL and mostly the CLI: removing an application (`DELETE
  /v1/applications/{id}`, `removeApplication`, `kernoid app remove`); reading, changing and removing a drive
  (`/v1/drives/{id}`, `drive`, `updateDrive`, `removeDrive`, `kernoid files drive|update-drive|remove-drive`) – a drive that
  holds files only with `with_content`; one group, role, instance role, tenant of the instance, service account, mail
  domain by its id or name; the TXT record of a domain also once it is verified; the registration tenant; a client secret
  of one's own for an application (32 to 256 random characters).
- **Idempotency keys:** a `POST` or GraphQL mutation of the administration API with the header `idempotency-key` can be
  repeated for 24 hours and answers the same; a secret shown once is left out of the repeated answer.
- **Versions:** `ETag` on tenants, accounts, groups, projects, applications, identity providers, drives and the instance,
  and on their parts and settings – roles, mail domains, project roles and grants, shares of files, policies, language,
  quotas, retention, usernames and contact addresses –, and `If-Match` on their changes and removals (`412`). Each has
  its own version, so changes of different parts do not refuse each other (KPR 0024, 4). SCIM's `If-Match` is checked in
  the transaction of the change.
- **Reading what could only be listed or set:** one role assignment, project role, authorization, project grant, share of
  files and service policy; an account's username and contact address with whether it is confirmed
  (`/v1/accounts/{id}/username`, `…/contact`, `kernoid account show`; needs `accounts.manage`).
- **A service account's secret may be chosen by the caller** (`secret` in REST and GraphQL, `kernoid account
  service-secret add --stdin`): `kss1.` and 32 random bytes in base64url, never shown again. A request repeated with its
  idempotency key is then complete even if the first answer was lost. Requests are recognised by a hash under the main
  key.
- **Directories of a drive** are listed and made by an administrator, to share them (KPR 0005, 12):
  `/v1/drives/{id}/directories`, `addDriveDirectory`, `kernoid files directories|add-directory`.
- **Service accounts in the web app's administration**, with their secrets.
- **`urn:kernoid:tenant:domain:<domain>`** as a scope of a login: only accounts of that tenant.
- **One-time links to set a password** (migrations 0118, 0119), all on the login UI's page `/login/password`, REST
  `/v1/password-links/redeem`, GraphQL `redeemPasswordLink`: the operator makes one (KPR 0001, 3.1; `kernoid account
  password-link`), an administrator has one sent to an account's confirmed contact address (`POST
  /v1/accounts/{id}/password-link`, `sendPasswordLink`), or people ask for one themselves (KPR 0003, 14; `POST
  /v1/password-links`, `requestPasswordLink`, “Forgot your password?” in the login UI) – per tenant, off by default: `PUT
  /v1/tenant/login-policy` with `password_reset`. A link works once, for 24 hours, or 30 minutes if asked for; the new
  password ends every session, a second factor is still asked for, and the account is told.
- **JMAP: calendars and address books are shared through `shareWith`** (KPR 0004, 8.2; RFC 9670), by the owner and by
  grantees with `admin` – so far only an administrator could.
- **JMAP: the filter `header` of `Email/query`** (RFC 8621, 4.4.1), over at most 2000 messages opened per query.
- **`@kernoid/sdk`, the TypeScript SDK, for apps by anyone** (`kit/ts`, now MIT, on npm from this release):
  `BrowserLogin` – login with PKCE, tokens in memory, the tab or the browser, renewed once over all tabs –; `JmapClient`,
  typed for mail, calendars, contacts, files and tasks, with batches and references, refused objects as errors,
  uploads and downloads with progress, the server's limits; a copy kept in step (`sync`); push for pages of any origin
  over a streamed `fetch` (`listen`). Tasks as KPR 0004 has them. An example app, `kit/ts/examples/todo`.
- **Webhooks** (KPR 0024, 3; migration 0125): services outside hear of administration events by signed requests
  (*Standard Webhooks*), for a public list of types with ids only. Per tenant (the new permission `webhooks.manage`, which
  `tenant_admin` has) or for the instance, over REST (`/v1/webhooks`), GraphQL and `kernoid webhooks`, with
  versions like the other parts; secrets made by kernoid or chosen by the caller, replaced with an overlap, a log of 30
  days, sending again, tests, and a pause with a notice for a dead receiver. Receivers:
  `verifyWebhook` in `@kernoid/sdk`, `kernoid_crypt::webhook` in Rust.
- **The PROXY protocol on the mail ports** (KPR 0002, 9.1), versions 1 and 2: `mail.trusted_proxies` names the load
  balancers in front of SMTP, submission, IMAP and POP3 that say whose a connection is.
- **Notifications in kernoid built into a program** (KPR 0008, 9): `Embedded::notify()`; they are on unless
  `services.notifications` is off, and the program's process runs their work.
- **Push for every type** (KPR 0019, 10; migration 0126): push subscriptions are woken for calendars, contacts and files,
  too, and for whatever others share with the account, directly or through a group; accounts without mail may subscribe.
  The event stream and the WebSocket also tell of shared calendars and address books and of notifications, honour `types`
  and `dataTypes`, and hear of new shares within a minute. After the first, a `StateChange` names only what moved. The
  state of `EmailDelivery` is now the inbox's next UID.
- **Calendars, contacts and tasks without a server** (KPR 0004, 23; KPR 0025, 2): collections of an end-to-end encrypted
  space, over a relay, among peers and offline – `kernoid_spaces::collections` and, with the types and names of the calls
  to a server, `kernoid_client::collections` (each with the feature `collections`). Simultaneous changes to different
  properties both hold; to the same one the last holds and the other is shown as a conflict; a change beats a deletion.
  iCalendar and vCard files go in and out; `kernoid_client::tasks::raw_tasks` and `import` take tasks from a server and
  back. kernoid's apps do not show them yet.
- **A folder kept in step without a server:** `kernoid-tui sync` (found, invite, join, run as a service …; new page
  [Folders without a server](https://kernoid.dev/peer-sync/)), `kernoid_client::sync::space` and `sync::device` in the
  SDK (the feature `peer`), `kernoid_spaces::vault::tree`; `scripts/peer-check.sh` runs it with real processes. Each device
  clears old versions and trash of its own copy after 30 days in which it reached another one (`sync usage`, `clean`,
  `keep`; `sync::room`), and its keys are sealed with a key in the system's key store, a file or under a passphrase
  (`--key`; `sync::keys`); folders set up before are taken over. What a device takes of what others put in has a limit,
  100 GiB of contents and 1 GiB of names and versions at first (`sync limit`; `peer::Room`): what is beyond it is left with
  them, told, and fetched once there is room.
- **`RANGE=THISANDFUTURE`** (RFC 5545, 3.2.13): an override of a series that stands for all later instances, too, is
  applied everywhere – times, free/busy, CalDAV's expansion, JMAP's instances –, and a cancellation of "this and all that
  follow" calls off all of them, not only the first. `kernoid_pim::jscalendar::override_at`.
- `scripts/semver-check.sh`: the breaks in the kit's public interfaces since the last release; weekly in CI.
- **Tasks** (KPR 0004, 10 to 21): task lists and tasks over JMAP (`urn:ietf:params:jmap:tasks`, after
  draft-ietf-jmap-tasks-07) and as `VTODO` over CalDAV – subtasks and dependencies with their gaps (RFC 9253), single
  instances of a series, a program's own reference in a task (`kernoid:external`), filters by relation, shared lists
  with everyone's own keywords and alerts, notifications of what others did, encrypted lists. Every account has a list
  "Tasks" beside its calendar. The scope **`urn:kernoid:data:tasks`** gives an app the tasks and nothing else. In the Rust
  SDK `kernoid_client::tasks`. The worker sets off the alerts: a `TaskAlert` to connected apps and push subscriptions,
  and for the action `email` a message to one's own address (notice kind `task.alert`).
- `kernoid-auth`: login sessions in SQLite, too (`sessions::DbSessions`, feature `sqlite`). A program that also uses
  `kernoid-spaces` needs sqlx 0.9.1 or later.
- **Access in SQLite.** `kernoid_platform::access` (KPR 0016) works in PostgreSQL and, with the feature `sqlite`, in SQLite.
  `access::migrate(&Db::from(pool))` makes the tables or takes over those `access::MIGRATOR` made; new are `Grants::write_now`
  and `Grants::listen`.
- **A server's node in SQLite.** `kernoid_relay::node::Node` (KPR 0012, 15) works in PostgreSQL and, with the new feature
  `sqlite` of `kernoid-relay`, in SQLite; `node::migrate(&Db::from(pool))` makes its tables where kernoid's migrations do not.
- **A relay without kernoid** (KPR 0025, 2): `kernoid_relay::Relay::alone` serves the relay's protocol from a program of its own, in
  PostgreSQL or, with the feature `sqlite`, from one file of SQLite; `kernoid_relay::migrate` makes its tables. The program `kernoid`
  itself needs PostgreSQL as before.
- **The system's key store on its own:** `kernoid-crypt` with `default-features = false` and the feature `keystore` keeps a
  program's secrets in the Keychain, the Credential Manager or the Secret Service, without OpenPGP and the SDK around it. In
  `kernoid-client` the feature `keystore` and `kernoid_client::keystore` stay as they are.

### Changed

- **Contents inside events, tasks and contacts are answered as blobs** over JMAP, as RFC 9610 wants it: a photo another program
  wrote into a contact, or a file into an event, has a `blobId` to download it by instead of a `data:` URI with all of it.
  What is stored does not change. For programs that showed `uri` as it was.
- `kernoid-relay`: what only a relay inside kernoid needs – `Relay::new`, `holder`, `remove_destroyed_vaults` – is in the
  feature `installation`, on by default.
- Certificates from files (`mail.tls`, and `http.tls` beside ACME) are refused, with a message, when the key is another's; a changed pair
  that does not fit yet keeps the one in use. Refused, too, are certificates whose key writes out the parameters of its elliptic curve
  instead of naming it (which RFC 5480 forbids) – LibreSSL, the `openssl` of macOS, makes such by default. A
  fitting one: `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve …`.
- `kernoid-spaces`: synchronising with a relay that no longer has what a device read from it or wrote to it – it was
  restored from a backup – ends with the new error `SyncError::RelayBehind` instead of going on in silence. Whoever matches
  `SyncError` exhaustively has one more case; `StreamBackend::last_stream_record` has a default.
  `Streams::read_on` reads what is new without that end, for changes that follow; vaults and collections use it.
- The TypeScript SDK moved from `web/sdk` to `kit/ts` and from AGPL to MIT. `OidcClient` fetches discovery and keys
  anew after a failure instead of remembering it. `progressOf`: a participant who said nothing about their progress has
  not done the task.
- **Command lines read by kernoid's own parser** (`kernoid_base::cli`, feature `cli`) instead of clap, in `kernoid`,
  `kernoid-operator`, `kernoid-runner`, `kernoid-tui` and `kernoid-proof`: every command, option, default and environment
  variable stays. Different: an empty environment variable counts as not set; `-h` prints what `--help` prints; help no
  longer shows the current values of environment variables, and errors never repeat values that were not expected.
  `kernoid-proof show` refuses the options of `verify`.
- **Background work, one schedule per store** (KPR 0018, 3.4): `kernoid.mail.housekeeping` does mail only; beside it
  are now `kernoid.calendars.housekeeping`, `kernoid.files.housekeeping`, `kernoid.relay.housekeeping`,
  `kernoid.notify.housekeeping` and `kernoid.storage.garbage`. Held emails and notifications are jobs, added in the
  transaction that stores them. While workers of 0.9 and of this version run side by side during an upgrade both do
  the work, each thing still once.
- `kernoid-blob`: `BlobError` has the variants `Mismatch`, `TooLarge` and `NotFound` (an object that went away, a bucket
  that is not there – `Object` before); it and `S3Config` are `#[non_exhaustive]`: make one with `S3Config::new`.
  `put_reader` stores what fits into one part (8 MiB) in one request, so that an empty original can be stored in S3
  too, and leaves nothing behind when the storage fails at the end.
- **KPRs:** nineteen living documents instead of twenty-three. Five are retired and say where their
  sections went; new are KPR 0023 (federation and provisioning) and KPR 0024 (administration, configuration
  and modules, with a registry of kernoid's names); KPR 0004 now specifies tasks. What is not built yet is marked OPEN.
  Later features are on the documentation's new page Roadmap.
- **kernoid's own HTTP client** `kernoid-http` (`kit/http`, MIT, new on crates.io) in place of reqwest in the server,
  the SDK, spaces, the terminal app and the bridge of the apps: HTTP/1.1 with strict framing, streamed bodies, a
  keep-alive pool, the environment's proxies. reqwest and what came only with it (h2, quinn, tower …) are gone – 35
  packages from the kit's lock file. What is different:
  - Requests go out over HTTP/1.1 only.
  - Requests to addresses someone else chose (identity providers, back-channel logout, status and trusted lists, Web
    Push, Web Key Directory, MTA-STS) never go through a proxy of the environment by themselves: the address behind
    it could not be checked. **An installation that reaches the internet only through `HTTPS_PROXY` has to set the new
    `outbound.trust_proxy = true`** – the proxy then has to refuse names that lead to private addresses; HTTPS only and
    the refusal of URLs that name such an address or `localhost` stay. Web Key Directory lookups, which no setting
    let through a proxy, follow it too. They also refuse a few more special blocks
    (all documentation blocks, 6to4, Teredo, unassigned IPv6).
  - Redirects never carry a header that may be a credential to another origin, never a body there, and never lead from
    HTTPS to HTTP; no `Referer` is sent.
  - This machine (`localhost`, loopback addresses) is always reached directly, never through a proxy of the
    environment. A SOCKS proxy there is an error (it did not work before either).
  - For programs: `kernoid_auth::{outbound, provider}` take and give `kernoid_http::Client`; `outbound::client` takes a
    `Reach`; `relying::Settings` has a field `trust_proxy`;
    `kernoid_client::Error::from` takes `kernoid_http::Error`.
- New streams are named after their first key (KPR 0012, 19), at a relay too. The store of a device goes to version 6 when it is opened.
- `kernoid_client::e2e::Vaults::open` takes the key the device's store is sealed with (`Store::open_sealed`): no store of vaults is written in the clear any more. A program's
  own `StreamBackend` gets `set_purging`, `StreamState` the field `purging`.
- **`kernoid_platform::jobs`:** `Queue::new` takes a pool of either database or a `Db`, `add` and `schedule` a connection or
  transaction of either; `Queue::pool` and `channel` are gone (`db`, `listen`). `QueueError::Database` holds
  `kernoid_db::Error`. sqlx is 0.9.1 at least. The gauge `kernoid_jobs` counts up to 100 000 per state and kind; asking for the
  next due job no longer reads all waiting ones.
- **Lists of the administration API come in pages** – `{"items": […], "next": "<cursor>"}` instead of an array, with
  `limit` (100, at most 500) and `cursor`; in GraphQL `items` and `next` with the arguments `limit` and `cursor`. The
  audit log's `before` is now `cursor`. `/v1/roles` and `/v1/instance/roles` list the roles; who holds them is at
  `/v1/role-assignments` and `/v1/instance/role-assignments`.
- **Creating and changing answer with the whole object** (`201`, `200`); a `PATCH` is one command: all of it or nothing.
- **GraphQL:** REST and GraphQL share their types, so several names changed. Types lost the suffix `Object`
  (`Drive`, `Mailbox`, `MailGrant`, `FileGrant`, `Collection`, `CollectionGrant`, `IdentityProvider`, `ServicePolicy`,
  `SessionSummary`, `SharedStore`, `SieveScript`, `AuditEntry`, `CredentialLink`, `QueuedRecipient`), lists are `<Type>List`.
  `renameTenant` and `setTenantPolicy` are `updateOwnTenant`; `renameGroup` and `setGroupSendAs` are `updateGroup`;
  `updateAccount`, `updateTenant` and `updateIdentityProvider` answer with the object. `setApplicationOptions` takes
  `options`, `setTenantEndToEndPolicy` takes `policy`, whose rules are the enum `EndToEndRule`; `recoveryKey` is an object;
  `TenantDomain` has `record { name value }`, always there; `roles` and `instanceRoles` list the roles,
  `roleAssignments` and `instanceRoleAssignments` who holds them; an import's `refused` are objects.
- **Stricter administration** (KPR 0024, 5): nobody grants, revokes or defines a role with permissions they do not hold;
  changing addresses, usernames, contact addresses, groups that hold roles and identity providers of stronger accounts
  needs what those accounts hold; an account holding any permission is not linked to an identity provider by its address
  alone. The checks and those for the last administrator run in the transaction of the change.
- **Errors come from one table** for REST and GraphQL. New GraphQL codes: `CHANGED`, `TOO_LARGE`, `CONSENT_REQUIRED`; an
  invalid OpenID Connect token is `UNAUTHENTICATED`.
- **Problems a program can read** (KPR 0024, 4 and 10.5). Every problem has a `type` of its own – `invalid`, `refused`,
  `not-found`, `service-off`, `exists`, `idempotency-key-reused` and so on below `urn:kernoid:problem:` – where most had
  `about:blank`, and `errors` names what is at fault: a member of the body as a JSON Pointer, a parameter or a header.
  GraphQL has both in `extensions`. What changes for programs that looked at the status alone:
  - a service the installation does not run answers `404` with `service-off` and `service` everywhere, no longer `400`
    or `409`; the routes of such a service are there and say so;
  - a mail domain an identity provider already takes is `409`, an unknown signing key `404`, both were `400`;
  - a body that is no JSON or lacks a member, and a path or query that cannot be read, are problems too, no plain text;
  - without the permission the answer is `403` before anything is looked up; finding a tenant to grant a project to
    needs `projects.manage`.
- **Runners** with service accounts are checked at every request through introspection; the program's application must be
  confidential.
- The Rust interfaces of `kernoid-accounts` and `kernoid-passport` changed accordingly: conditions of a change name a
  `version::Versioned`, `begin_request` takes the request instead of its hash; updates as structs
  (`TenantUpdate`, `GroupUpdate`, `ApplicationUpdate` …), lists take a `Page`, grants on mail, files and collections are one
  module (`grants`).
- **Service accounts with an instance role** need secrets that end within a year: the role, a group that holds it and a
  secret without such an end are refused otherwise. Accounts of 0.9 that break the rule keep working. Adding a secret to
  a service account needs the permissions the account itself has.
- **JMAP: one skeleton for every type** (`kernoid-jmap`, module `method`) instead of a copy per file. What clients see
  of it:
  - Instances of recurring events have the id `<event id>_<YYYYMMDDThhmmss>`, the recurrence id in the event's time
    zone, instead of `<event id>.<seconds>`: a dot may not be in an `Id`. The old ids are still read. Instances of
    all-day and floating events in a calendar with a time zone have the right date.
  - Members of a `*/set` answer that hold nothing are `null` for every type; some were `{}` or `[]`.
  - Filters, sorts and arguments of the wrong type are refused (`unsupportedFilter`, `unsupportedSort`,
    `invalidArguments`) instead of being ignored, a patch that is no object is `invalidPatch`, and creating, changing
    or destroying what a type does not allow is answered in `notCreated`, `notUpdated` or `notDestroyed`.
  - `maxObjectsInGet` holds for every `*/get` but `FileNode/get` with `ids: null`; `ContactCard/get` and
    `CalendarEvent/get` with `ids: null` answer `requestTooLarge` above it instead of a part. The SDK and the web app
    read long lists in pages. Ids named twice are answered once.
  - `#<creation id>` stands for the new id in every method; for blobs, links and push subscriptions it never did.
  - Every query but `Notification/query` takes `anchor` and a negative `position`; `ifInState` holds for submissions and calendar
    notifications.
  - `FileNode/set` and `/copy`: a node whose `shareWith` is refused is not left behind; a failing storage fails the
    one object, not the whole method; copying from an unknown account answers `fromAccountNotFound`.
- **One feed of changes** (`kernoid_store::feed`, PostgreSQL channel `kernoid_feed`) in place of `kernoid_mail::MailEvents`
  and its channel's name in three crates. New processes still hear old ones; while an installation is replaced process
  by process, streams and `IDLE` on old processes do not hear of changes made by new ones.
- **Tasks are no longer events in JMAP.** `CalendarEvent/*` neither shows nor takes `VTODO`s, calendars made through JMAP
  take events only, and `CalendarEvent/parse` answers with a list of events per blob. Migration 0120 tells clients so; a calendar
  that takes tasks is now a task list, too. Over CalDAV nothing changes for existing calendars; a calendar that takes no
  tasks refuses them (`supported-calendar-component`).
- `GET …/collections` (REST) and `collections` (GraphQL) say which `components` a calendar takes and which is the
  default task list.
- **`kernoid-tui sync` reads its arguments with `kernoid_base::cli`**, like the other programs: the commands are the same,
  each has its own help, and a mistake ends with exit code 2 (it was 1). A name that begins with `-` comes after `--`.
- **`kernoid_platform::access` is on `kernoid-db`.** For programs that use it: `Grants::install` and `open` take a pool as before,
  or a `Db`; `Grants::write` takes `&mut` of a transaction or a connection of sqlx – of a pool's connection `&mut *connection`;
  `GrantsError::Database` holds a `kernoid_db::Error`. The `NOTIFY` of a write goes to `kernoid_access_<schema>` instead of
  `kernoid_access`, still with the revision (`Grants::listen` hears it): programs that listen themselves change the name.
  Tables and data stay as they are, and nothing has to be migrated in PostgreSQL.
- **`kernoid-auth` keeps sessions through `kernoid-db`**: `sessions::DbSessions` takes the place of `PgSessions` –
  `DbSessions::new(pool)`, and once at start `sessions::migrate(&Db::from(pool))` instead of `PgSessions::migrate(&pool)`. It
  takes over the table that is there; nobody has to log in again.
- **`kernoid_relay::node` is on `kernoid-db`**: `Node::new` takes a pool as before, or a `Db`. Tables and data stay; migration
  0140 renames an index. While a program is replaced process by process, two processes must not write as the same node:
  what the old one writes offline would be sent before what waits from the new one.
- **Notifications are sent at least once** (KPR 0019, 2.1): no transaction waits for the mail server or a push service any more. A
  delivery is leased for five minutes, sent, and recorded; a worker that stops in between leaves one that is sent again.
  Such mails have the same `Message-ID`, and pushes of notifications a `Topic`. Sending one may take two minutes.
  - `kernoid migrate` adds the recipient to `notify_deliveries` and fills it in steps, with new indexes; migrations in SQL are
    not needed. **Processes of 0.9 may go on meanwhile:** what they store is delivered, by them or by this version, and
    a notice still goes out once. Until the last of them is gone, mail they sent does not count towards the 20 an hour,
    and clients connected to them hear of a notice this version stored only with the next change they hear of or when they ask.
  - For programs that use the feature `notify`: run `notify::migrate(&Db::from(pool))` as the owner, after kernoid's migrations if they
    are used. `Notify::new` takes a pool of either database or a `Db`; `send` and `write_preference` take a transaction of
    either; `Notify::pool` (now `db`) and `with_mail_events` are gone – changes are announced always, on the channel
    `kernoid_notices_<schema>`, which kernoid's feed hears. `NotifyError::Database` holds `kernoid_db::Error`; `is_database` says
    whether the transaction is lost. `Mailer` and `Pusher` may be asked twice for one notice.
- **`kernoid_platform::privacy` is on `kernoid-db`.** `kernoid migrate` adds indexes; tables and data stay. For programs that use
  it: `privacy::migrate(&Db::from(pool))` as the owner after kernoid's migrations; `PrivacyError::Database` holds
  `kernoid_db::Error`, and there is a variant `Objects`; `Privacy::events` is an `Option`; `SubjectKeys` takes a transaction of
  either database and has no `pool`; `read_export` gives a stream whose errors are `PrivacyError`s. **`Holder` has the new
  method `objects`** every holder has to answer: which of the ids a hold names are the subject's, and of which kind.
- **An erasure without a grace period cannot be withdrawn**, not even in the moments before the worker begins; it is refused
  instead of depending on who is faster.
- For those who build on the crates, holds add: `Mail::expunge` and `Mail::remove_from_mailbox` return `Removed` – the UIDs
  gone, and whether some were held –, new variants `Held` of `MailError`, `FilesError`, `GroupwareError` and `NotifyError` (and
  its `Holds`), and the provided methods `Holder::kind_of` and `Recipients::held`.
- **An erasure is done once the list of erased subjects is stored**, which is now written for many at once: deleting a tenant with
  thousands of accounts wrote it once for each.
- `Limits::blocks` reads in pages: it takes the last block seen and a limit. The lists of blocks in REST, GraphQL and
  `kernoid limits` go on past 1,000.
- **The relay is on `kernoid-db`.** Protocol, tables and data stay, nothing is migrated. For programs that use `kernoid-relay`:
  `Relay::new` is called as before; `used`, `spaces`, `remove_space` and `remove_destroyed_vaults` fail with a `kernoid_db::Error`
  instead of sqlx's; `RelayError` no longer shows its status and text as fields. When writers keep getting in each other's way, the relay answers
  503 instead of 500: the request may be sent again.

### Removed

- **The relay's first protocol** (`/relay/<scheme>/v1/…`: member lists and envelopes) – no program uses it any more –
  with `kernoid_spaces::Replica` and its member lists in `kernoid-crypt` (`MemberList`, `MemberRecord`, `MemberKeys`,
  `SpaceKey`, `Envelope`, `Invitation`, `JoinRequest`, `request_signature`, `verify_request` at the crate's root; those
  of `kernoid_crypt::stream` stay). `kernoid_spaces::store::Backend` keeps a program's settings alone. What an older
  store holds of it stays in the file, unread. Streams (KPR 0012) are the protocol; their paths stay `/v2/`.
- **New OpenPGP vaults** (KPR 0006, 6): every new vault is one on a space (KPR 0006, 10), and
  `kernoid:newVault` without a `space` is refused. Those there are stay readable and shareable and move with
  `move_vault` or in the web app. With them go `kernoid_client::e2e::E2e::create_vault`, the bridge's `createVault` and
  the OpenPGP variant of `kernoid_files::NewVault`, now a struct. An installation without `[services] relay` offers no
  new vaults.

### Fixed

- **Web app, on small windows and phones**: the month's weekdays slid under the first row of days when something stood above
  the calendar, such as the key to unlock; they keep their height now and stay in view when the days scroll. The sections'
  bar at the bottom of a phone lay over every dialog and hid its last buttons.
- **`ifInState` could miss a change of somebody else** (JMAP, RFC 8620, 5.3): it was compared before the first change of a call,
  and a change in between slipped through. It is now checked in the transaction of the first change, for mail, mailboxes,
  events, tasks, contacts, their collections and files, also when sharing is all that changes; such a call answers
  `stateMismatch` and changes nothing. `ifFromInState` of `Task/copy` and `FileNode/copy` holds for what is copied, and
  `FileNode/copy` reads `destroyFromIfInState`, which it ignored.
- The entries of an event's `links` keep their ids over JMAP; they were numbered anew with each change.
- A tenant the relay is open for (`relay.open_for_tenant`) cannot be deleted while the configuration names it; a relay that
  finds it deleted says so in the log and is open for no one.
- Deleting an account, a service account or a tenant where the installation has no privacy answers 403 to whoever may not
  delete, not that the service is off.
- **App kit on phones and tablets:** the bar on top of a page had to share its height with the system's status bar – on an
  iPhone hardly anything was left of it. It grows by it now; beside the side bar, mail and files no longer lie below the
  status bar. The trail of a directory begins at the left, and people in mail have the initials and the colour the web
  app gives them (`KAvatar.address`).
- **Notices could not be deleted, nor expired ones cleaned up, where kernoid runs as a role of its own** (Compose, Helm, the
  operator): the statement needed a right on `notify_destroyed` the role never had.
- **The relay could lose a large original**: of two uploads of the same one at the same time, the second left the object marked for
  removal, and the worker removed it an hour later though it was needed; and an original sent again within an hour of its
  removal was accepted though its object was about to go. The mark is taken back now, or the upload refused with 503.
- Withdrawing an erasure no longer lifts a restriction that was asked for on its own, nor the reverse; the last
  administrator of a tenant or the instance, and accounts that are no person's, are not erased.
- **A deleted tenant came back with an older backup**, with its names and settings: it is on the list of erased subjects now,
  and the worker deletes it again (KPR 0020, 4.4). Tenants deleted before this release are not on it.
- `kernoid keys rewrap` left the secret of the list of erased subjects, and the list itself, under the old main key: once that
  was removed from the configuration, neither could be read.
- A hold on a single object was shown as one on a kind.
- A request about privacy moved one step every five minutes, so that a person to be erased stayed logged in for up to ten:
  the worker now begins at once, logs the person out first and goes on as long as there is something to do.
- Two requests of the same kind for one person, made at the same moment, were both opened.
- A hold now keeps the trash and junk of whom it covers from being emptied by their retention.
- A stream purged while the relay could not be reached is removed there even if another device gave it a new key
  meanwhile: it is hidden at once and forgotten when it is done, instead of the other way round (KPR 0012, 11).
- The web app shows changed and removed instances of a series in an encrypted calendar, and changes or removes one itself.
  It left them out, and saving the series **deleted them**, with all else another program had written of the event. Events
  there are shown in their own time zone.
- A series the web app moves to another time takes its changed and removed instances along, in every calendar: a removed one
  came back, and a changed one stayed beside the new one.
- The same in the Rust SDK, and so in the terminal app and the app kit, for calendars and task lists, encrypted ones too:
  `calendars::update`, `calendars::sealed::update` and `TaskForm::patch` take along what single instances have of their
  own. Changing an event also no longer makes one that repeats every other week weekly.
- Where a series names its one weekday or day of the month, that day moves with it: a Monday series moved to Tuesday had one
  Tuesday and went on on Mondays. With several days, or a position such as "the first Monday", the rule stays and so do the
  days of its instances. What single instances have of their own without an instance left is dropped instead of showing as
  one more date, and a task ticked off is to do again if it moves to a time to come. The web app, the terminal app and the
  app kit ask before single changes are lost (in the Rust SDK `EventForm::loses`, `TaskForm::loses` and `unticks`; in
  `kernoid_bridge` `Kernoid.eventLoses` and `taskLoses`).
- A series that ends on a day keeps its last instance when it is moved: a later time of day dropped it, an earlier one or
  another day could add one. The rule's `until` moves with the start now; where the rule stays on its own days, the last
  instance stays the last.
- The web app's form of a task that repeats dropped every single change, ticks too, when a date changed. "All tasks of the
  series" now shows the date the series begins at, as for events.
- **One event of a series kept nothing else of its own when it was changed again** through the Rust SDK, and so in the
  app kit and the terminal app: a file attached to it alone, a reminder or its busy status were lost
  (`calendars::update_instance`).
- The app kit moved an event made in another time zone by the hours between when anything in it was changed.
- The web app says so where an erasure begins at once and cannot be withdrawn – no grace period is set –, names holds on
  single objects, and says that a deleted tenant is deleted again after an older backup is restored.
  `/v1/account/privacy` tells the days (`grace_days`).
- The app kit offers no participants in a calendar whose account has no mail, and says why – the refusal came only on
  saving; who is in an event already stays. `Calendar` of the bridge says it (`can_invite`). Nor does it say there that
  others hear of a deletion or an answer, or offer to write to a contact.
- Where a hold refuses a deletion, the app kit says so in the person's language, as the web app does.
- The web app works for accounts without mail: they can make a key for encrypted calendars, task lists and address books,
  which failed, and are offered neither participants nor settings for mail; how
  programs connect names only what the account has.
- Where a hold refuses a deletion, the web app says so in the person's language, not that they are not allowed – also for
  encrypted entries and contacts, which seemed deleted or did nothing. The rest of what was chosen goes, the held stays
  chosen; a folder that stays keeps its emails; what cannot leave an account is not left in both; an email taken back
  goes to the Trash.
- The web app offers to withdraw an erasure only where that is possible, and speaks of one thing in the singular.
- Accessibility of the web app: enough contrast for faint text, placeholders and initials in both themes; the month is read
  out in weeks and days; each area has a heading and is the page's main part.
- An all-day event has no time of day in the web app's dialog, which showed the day before west of UTC.
- The web app moves an event to a calendar of another account or an encrypted one: it asked the wrong account to change it,
  which failed. It is made there and removed here now; calendars that cannot take it as it is – with participants, or
  private – are not offered. A repeating event keeps its interval and end when something else of it is changed.
- An OpenPGP vault shared with a group gives its key to the group's members, as vaults on spaces do.
- The relay refuses the devices of a deactivated account, or of an account of a deactivated tenant, in a vault (`401`)
  – until now they read and wrote on until a member's app removed the person.
- A job with a deduping key that failed or lost its lease while another of its key waited could neither end nor be taken
  back – and held up taking back every other lost lease. It ends cancelled now; the one waiting does its work.
- A runner's log line or an error with a NUL character was refused by the database; the character is replaced.
- The terminal app's export of contacts wrote those of an address book several times when own and shared books were
  listed together.
- **Two changes at the same moment to one event or contact overwrote each other** (JMAP; two devices, or an answer to an
  invitation while its organizer changed it): each was worked out from what it had read and stored over what had come in
  between. Now both are kept; of the same property the later one stays. A change of an object with a move to another
  calendar or address book is one change. Two CalDAV writes with the same `If-Schedule-Tag-Match` could both be stored
  and send their messages; one gets 412 now. In Rust: `Groupware::change_event` and `change_contact`,
  `GroupwareError::Changed`.
- The terminal app no longer locks an unlocked key again when something arrives while another area is open.

### Security

- A new password, a second factor's reset, and what else administrators do to another account were checked before the
  transaction, not in it: two changes at the same moment could get around the check for the last administrator.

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

[Unreleased]: https://github.com/kernoid/kernoid/compare/v0.10.0...HEAD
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
