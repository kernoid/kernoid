<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0002 – Mail data model

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines kernoid's mail: how mailboxes, emails and threads are stored, how changes are tracked for JMAP
and IMAP, where content lives and how quotas are counted; how mail arrives over SMTP and is sent through submission
and a queue; how programs reach it (JMAP, IMAP, POP3); how it is shared and administered; and how it is searched,
kept, imported and exported. The model is JMAP Mail (RFC 8621) on the JMAP core (RFC 8620), with what IMAP4rev2
(RFC 9051) with CONDSTORE/QRESYNC (RFC 7162) needs: UIDs per mailbox and modification sequences.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Mail is data, not events

- **Administration of mail is events:** what an administrator decides about an account – its quota
  (`account.mail_quota_set`), shared mailboxes, who may use whose mail (section 12).
- **Mail itself is tables** in PostgreSQL – mailboxes, emails, threads – changed in ordinary transactions. An
  append-only log could not forget a deleted email.
- **Content is in object storage**, sealed with the tenant's key (KPR 0001, 6): the raw message as received, one object
  per email under `tenants/<tenant>/mail/<account>/<email>`.

What PostgreSQL holds of an email is what listing, sorting, threading and search need: addresses, subject, date,
size, preview, keywords. It is not sealed by kernoid; it is protected like the rest of the database.

## 2. Mail accounts

Every account with the service `mail` (KPR 0003) has one mail store, created at first use together with the default
mailboxes: `mail_accounts` holds its tenant, its **modification sequence** (`modseq`) and the bytes used.

The row also holds the store's **settings**, changed by its owner (`GET`/`PUT /v1/account/mail-settings`) – data, not
events:

- `trash_retention_days`: how long its Trash keeps emails; none means the tenant's days (13.2).
- `default_from`: the address new emails come from in the web app; one the account may send from (10.1).
- `undo_send_seconds`: how long the web app holds what it sends so that it can be taken back (0–30, default 0; 11.1).
- `mailbox_names`: names the account gives the stores it reaches – its own and shared ones – shown instead of their
  addresses; each account names them for itself (`PUT /v1/account/mail-settings/mailbox-names/{account}`).

All changes to an account's mail take its `mail_accounts` row (`FOR UPDATE`) first: changes to one account are
serialised, changes to different accounts do not wait for each other. A delivery to many recipients changes each
account in its own transaction.

## 3. Mailboxes

| Field | Notes |
|---|---|
| `id` | UUIDv7, the JMAP id |
| `parent_id` | another mailbox of the account, or none |
| `name` | 1–255 characters, no control characters and no `/` (the IMAP hierarchy separator); unique among siblings |
| `role` | `inbox`, `drafts`, `sent`, `archive`, `junk`, `trash` (the IANA registry of RFC 8621); each role at most once per account |
| `sort_order` | as in JMAP |
| `is_subscribed` | IMAP subscriptions and JMAP `isSubscribed` |
| `uid_validity`, `uid_next` | IMAP: UIDs of a mailbox only grow; `uid_validity` is set once when the mailbox is created |

- **Default mailboxes:** Inbox, Drafts, Sent, Archive, Junk and Trash with these roles. Clients show them in their own
  language by role.
- The mailbox with the role `inbox` cannot be destroyed. A mailbox with children cannot be destroyed; one with emails
  only if the caller says what happens to them (JMAP `onDestroyRemoveEmails`): emails in no other mailbox are
  destroyed, the others only leave it.
- Moving a mailbox below itself or a descendant is refused.
- Counts (`totalEmails`, `unreadEmails`, `totalThreads`, `unreadThreads`) are computed when asked, not stored.

## 4. Emails

| Field | Notes |
|---|---|
| `id` | UUIDv7, the JMAP id; also names the object with the raw message |
| `thread_id` | set once (JMAP `threadId` is immutable, RFC 8621, 4.1.1) |
| `size` | bytes of the raw message |
| `received_at` | when kernoid received it, or the date an import gives |
| `sent_at` | the `Date` header, if any |
| `message_id`, `in_reply_to`, `references` | from the headers; the newest 100 of `references`, and an id of more than 2000 bytes as `sha256:<hex>` for threads (section 5) |
| `subject`, `from`, `to`, `cc`, `bcc`, `reply_to`, `sender` | addresses as JSON lists of `{name, email}` |
| `preview` | at most 256 characters of the text, as JMAP `preview` – of HTML its readable text only, without link targets, list markers or quotation prefixes, white space collapsed |
| `has_attachment` | |
| `keywords` | JMAP keywords and IMAP flags (`$seen`, `$flagged`, `$answered`, `$draft`, …), lower case |

An email is in **one or more mailboxes** (`email_mailboxes`, JMAP `mailboxIds`) with a UID in each – a new UID
whenever it is added to a mailbox, so IMAP clients see a move as an expunge plus a new message. An email in no mailbox
does not exist: removing it from the last one destroys it. IMAP's `\Deleted` is kept there too
(`email_mailboxes.deleted`), as a mark of the email in that one mailbox (11.2).

- **Import** parses the message, refuses what exceeds `mail.max_message_size` or the quota, writes the sealed object,
  then the rows. Delivery and JMAP `Email/import` both import.
- **Nothing a message contains keeps it out.** What is stored beside the object is a summary, and it yields: NUL, which
  PostgreSQL's text does not have, is left out or becomes a space or U+FFFD; and if PostgreSQL refuses the rest for
  its content, the email is stored with less of its text in the index (13.1), and in the end with nothing but its
  size, dates and mailboxes. The message itself stays as it came.
- **Keywords** follow IMAP's flag syntax (RFC 9051, `atom`): 1–255 printable ASCII characters without
  `( ) { ] % * " \` and space. `$deleted` is not one of them: the mark belongs to a mailbox, not to the email.
- **Destroying** an email removes its rows and hands its object to garbage collection (section 7).
- Copying an email to **another account** (JMAP `Email/copy`) imports the raw message again: an object belongs to one
  account, and tenants have different keys.

## 5. Threads

Two emails are in one thread if their **base subjects are equal** – the subject without `Re:`, `Fwd:` and the like
(RFC 5256, 2.1, including the markers of other languages such as `AW:`, `WG:`, `SV:`) – **and they share a message
id**: their own `Message-ID`, an `In-Reply-To`, a `References` or a `Resent-Message-ID`. Each email's ids are kept with
a hash of its base subject (`email_thread_refs`); a new email joins the thread of the earliest email that matches, or
starts a new one.

Threads are **never merged**: when a new email matches emails of several threads, it joins the thread of the one
stored first, because `threadId` must not change (RFC 8621). A thread ends when its last email is destroyed.

## 6. Changes and states

Every change takes the account's next `modseq` and writes one row per changed object to `mail_changes`:
`(account, modseq, type, id, created/updated/destroyed)`, type being `mailbox`, `email` or `thread`.

- **JMAP state strings** are the `modseq` of the last change. `*/changes` reads the journal from a given state: an
  object created and destroyed in between is left out; one created is reported as created even if it changed later. A
  change of an email changes the state of its mailboxes too (RFC 8621, 2).
- An answer never holds more than `maxChanges` objects, nor more than 5000. It ends between two states, never inside
  one change: where a single change touched more objects than that – a mailbox destroyed with its emails –, there is
  no state between to answer with, and the answer is `cannotCalculateChanges` (RFC 8620, 5.2); the client reads
  everything anew. All journals of kernoid – mail, calendars and contacts, files, notifications – follow this one rule
  (`kernoid_store::journal`).
- **IMAP** uses the same counter: an email's `MODSEQ` in a mailbox is the `modseq` of its last change there
  (`email_mailboxes.modseq`); a mailbox's `HIGHESTMODSEQ` is the account's.
- **Retention:** the worker removes journal rows older than `mail.changes_kept_days` (30). A state older than the
  oldest row kept (`mail_accounts.changes_floor`) gets `cannotCalculateChanges` (RFC 8620, 5.2).
- For `VANISHED` (QRESYNC), `mailbox_expunged` keeps the UIDs that left a mailbox with their modseq as long as the
  journal.

## 7. Content and garbage

Object storage is not transactional. So that no email exists without its object and no object without an email:

1. Before the object is written, a row in `blob_garbage` names it, due in an hour.
2. The object is written.
3. The transaction that adds the email removes that row.

If kernoid stops between 1 and 3, the worker removes the object an hour later. Destroying an email writes the row with
its object due at once, in the transaction that removes the email. The worker deletes due objects and their rows, one
process at a time. Files use the same table (KPR 0005).

A **held submission** (11.1) works the same way: its message (`submissions/<id>`) is named in `blob_garbage` before it
is written, and the transaction that records the submission removes the row. Cancelling or sending the submission
marks the object due at once, in the transaction that changes its state.

## 8. Quotas

- An account's quota is `account.mail_quota_set` (bytes, or none for the tenant's default), kept in
  `accounts.mail_quota`. A tenant's default (`tenant.default_mail_quota_set`, `tenants.default_mail_quota`) holds for
  every account without its own, shared mailboxes included. Without either there is no limit.
- What counts is the size of the raw messages, each email once, however many mailboxes it is in. An import that would
  exceed the quota is refused (JMAP `overQuota`).
- Calendars and contacts count towards the same quota (KPR 0004).

## 9. Receiving mail (SMTP)

kernoid is the MX of its tenants' domains: an SMTP server (RFC 5321) that accepts mail for their addresses and stores
it at once. It relays nothing: mail for other domains is refused.

### 9.1 The server

- Process role `smtp` (part of `all`), on `smtp.listen` (port 25). After `DATA`, only `CRLF . CRLF` ends a message –
  a bare LF is no line end there – so that no second message can be smuggled in behind the first.
- **Extensions:** `PIPELINING`, `8BITMIME`, `SMTPUTF8`, `SIZE`, `ENHANCEDSTATUSCODES`, `CHUNKING` (`BDAT`), and
  `STARTTLS` when kernoid has certificates (configured or from ACME). No `AUTH` on the MX.
- **Limits:** message size (`mail.max_message_size`), recipients per message (`smtp.max_recipients`, 100), concurrent
  sessions (`smtp.max_connections`), a timeout per command, and at most `smtp.max_received` (50) `Received` headers
  against loops.
- **Behind a load balancer** the mail ports (SMTP, submission, IMAP, POP3) read the client's address from the PROXY
  protocol, version 1 or 2, only from the proxies the operator names (`mail.trusted_proxies`). From them the header is
  required: a connection without a whole and right one within 10 seconds is closed, not taken for the proxy's. From
  anyone else it is not understood. A proxy that speaks for itself (`LOCAL`, `UNKNOWN`: its own checks) is its own
  client. Additions in version 2 are skipped; at most 4096 bytes of a header are read.
- **Vacation response:** JMAP `VacationResponse` (RFC 8621, 8) of each account, kept in `vacation_responses` (data,
  changed by the owner). While it is on, delivery runs it after the account's script as a generated Sieve `vacation`
  (RFC 5230); `sieve_vacation_sent` keeps that each sender is answered once. Not for junk or what the script discarded.
- **Malware:** when the tenant of a recipient (or of an SRS bounce) switched on a scanning module (`clamav`), the
  message is checked after `DATA` and before it is accepted: malware is refused with `554 5.7.1` and nothing is
  stored; a scanner that does not answer gives `451` unless it is set to let content through. Submission and IMAP
  `APPEND` check the same way for the sender's tenant; JMAP builds messages from uploads, which were checked.

### 9.2 Recipients

`RCPT TO` is answered from the directory, so that nobody gets a bounce later:

- An address of an **account** with the service `mail` – also with a subaddress (`alice+news@…`, KPR 0001) – delivers
  to it; without the service, the address is unknown.
- An address of a **group** delivers to each member that has mail: groups are distribution lists
  (`group.address_added`, `group.address_removed`; group addresses are in `addresses` with account addresses, one owner
  per address in the installation).
- `<postmaster>` without a domain (RFC 5321, 4.5.1) is the postmaster of the domain `smtp.hostname` is in.
- Unknown addresses are refused (`550 5.1.1`), and so are deactivated accounts and tenants (`550 5.2.1`) and domains
  kernoid does not serve (`550 5.7.1`). An account at its quota is told to try later (`452 4.2.2`) – also when the
  size the client declares (`SIZE`) does not fit any more, and a group when none of its members has room.

### 9.3 Checks

DNS is resolved with caches; signatures are verified with AWS-LC.

- **iprev** (the client's address resolves to a name that resolves back to it), **SPF** for `HELO` and `MAIL FROM`
  (RFC 7208), **DKIM** (RFC 6376), **ARC** (RFC 8617), **DMARC** (RFC 7489).
- **SPF** with macros, `exp=` and the limits of RFC 7208, 4.6.4 (ten terms that cause DNS lookups, two void lookups);
  the `p` macro expands to `unknown`.
- **DKIM** with RSA-SHA256 (keys of at least 1024 bits, RFC 8301) and Ed25519-SHA256 (RFC 8463); `rsa-sha1` gives
  `policy`. At most ten signatures of a message are checked.
- **DMARC** finds the policy and organizational domains by the DNS tree walk of draft-ietf-dmarc-dmarcbis (4.10: at
  most eight queries, `psd=` ends a walk), not by a public suffix list; it honours `sp=`, `np=` and `t=y` (the policy
  one step milder; `pct` below 100 counts as testing).
- **ARC** is validated as RFC 8617, 5.2 says. kernoid adds no ARC sets of its own.
- **`From`:** a message with more than one `From` header, or addresses of more than ten domains in it, is refused
  (`550 5.6.0`): RFC 5322, 3.6 allows one, and programs differ in which they show. With several domains each is checked,
  and the strictest outcome counts (RFC 7489, 6.6.1). A header section of more than 1 MiB is refused (`552 5.3.4`).
- **DNS that does not answer** is no failed check: if no aligned SPF or DKIM result passes and one of them had an error
  that may pass, DMARC gives `temperror`; with `p=reject` the client is asked to try again (`451 4.7.0`), otherwise the
  message is taken.
- Results go into an `Authentication-Results` header (RFC 8601) and a `Received-SPF` header. An
  `Authentication-Results` header that arrives with the message and claims kernoid's host name – however it is folded,
  quoted or commented –, or that cannot be read, is removed.
- **DMARC `p=reject`** with a failing result is refused (`550 5.7.1`); `p=quarantine` goes to Junk.
- **Basic spam filter:** a score from these results and from the message (no `Message-ID`, no `Date`, no `From`, a
  sender name claiming a local domain the checks do not support); mail at or above `smtp.junk_score` goes to Junk with
  an `X-Spam-Status` header.

### 9.4 Delivery

- After the data, kernoid adds `Received`, `Authentication-Results` and `Received-SPF` and delivers to every recipient
  before it answers. There is no queue for incoming mail: `250` means stored – or, for a recipient who cannot have it,
  that the sender is told.
- **One way in** for the MX, submission and JMAP, with a result for each recipient: what stops one – a full mailbox, a
  message their mailbox refuses – stops nobody else. If something fails that may work later (the database, object
  storage), the client is asked to try again (`451`). If some recipients have it and others cannot, the answer is `250`
  and the sender gets a bounce for the others; that only for a sender SPF confirms and mail that is not junk, so that
  nobody is sent bounces of mail they never wrote. Otherwise, and when nobody could have it, the refusal is the answer
  (`452`, `552`, `550`).
- **`Return-Path`** (RFC 5321, 4.4): each email stored by a delivery begins with one, the envelope's sender (`<>` for a
  bounce). One brought along is left out after the checks – a DKIM signature may cover it – and before the script runs, so
  that neither a script nor what goes on through the queue carries it.
- **Sieve** (RFC 5228): the account's active script decides – `keep`, `fileinto` (with `:create`), `discard`, flags
  (`imap4flags`), and `redirect` and `vacation` through the queue (10.6). Scripts are stored per account
  (`sieve_scripts`), checked when saved (errors name line and column); at most one is active.
- Supported extensions: `encoded-character`, `fileinto`, `envelope`, `reject`/`ereject` (RFC 5429), `imap4flags`,
  `variables`, `vacation` with `vacation-seconds`, `relational` with `comparator-i;ascii-numeric`, `body`, `copy`,
  `date` and `index`, `mailbox`, `subaddress`, `enotify` and `duplicate`. A run's work, actions, redirects (5) and
  variables are bounded. Scripts requiring another extension do not compile; a stored script that no longer compiles
  keeps every message, and so does an action that cannot be carried out (`fileinto` with `:create` and a name no mailbox
  can have): the message goes to the inbox.
- **Duplicates:** a delivery whose `Message-ID` the account received in the last seven days is skipped. This makes
  retries safe: recipients that have it already skip it. What counts is what was delivered (`mail_deliveries`, a hash of
  the `Message-ID`, recorded in the transaction that stores the email), not what the account has: a mail to oneself
  arrives beside the copy in Sent. What a script sends on is recorded the same way, for each address, with the queueing –
  if that fails, the delivery fails and is tried again, and nothing goes out twice.

## 10. Sending mail

### 10.1 Submission

- Accounts send through **submission** (RFC 6409) on port 587 with `STARTTLS` and on port 465 with implicit TLS
  (RFC 8314), in the `smtp` role; without certificates there is no submission. `AUTH` (`PLAIN`, `LOGIN`) only over TLS.
- **Credentials:** an **app password** – made per device, shown once, 120 random bits, stored as SHA-256
  (`account.app_password_added`, `account.app_password_removed`; the hash in `account_app_passwords`). Resetting an
  account's second factors removes its app passwords, and so does a new password, unless whoever changes their own keeps
  them (KPR 0003). The account's own password works only for accounts that need no
  second factor. Failed attempts count like failed logins (KPR 0001). `OAUTHBEARER` (RFC 7628) and `XOAUTH2` take a
  kernoid access token with the scope `mail` of an account with mail – and, if the program names a user, that user's.
- **A login that ended** (KPR 0003, 11) sends nothing more: whether it stands is checked at `MAIL FROM`, at `RCPT TO` and
  before a message is taken, also one that began before (`530 5.7.0`). The connection may log in again.
- **Senders:** `MAIL FROM` and every address in `From` MUST be addresses of the account, of an account it may send as
  (12.2), or of a group whose members may send as it (`group.send_as_set`).
- kernoid adds `Received`, and `Message-ID` and `Date` if missing, and delivers: to local recipients at once, as in
  9.4 but without the spam filter; to everyone else through the queue, which signs with DKIM (10.3).
- What an account sends is counted and bounded (KPR 0021, 3), however it sends it.

### 10.2 The queue

Outgoing mail waits in PostgreSQL – `outbound_messages` with the sealed message in object storage, and
`outbound_recipients` with each recipient's state – so that any worker can deliver it and nothing is lost when a
process stops.

- A worker takes the due recipients of one domain for a lease of a few minutes (`FOR UPDATE SKIP LOCKED`), delivers
  them in one connection and records each result. It renews the lease while it works, and a result counts only under
  the lease it was made with. Domains are delivered to side by side (20), so that a slow server holds up only its own.
- **Retries:** after 2, 5, 15 and 30 minutes, then hourly, then every four hours, for `smtp.queue_days` (5). A
  permanent refusal (`5xx`) ends at once.
- **Bounces:** a recipient that fails for good is reported to the sender as a delivery status notification (RFC 3464)
  in their inbox – the account that sent it, also when it sent as a group; of mail a script sent on, the original sender
  gets it through the queue. Mail with an empty `MAIL FROM` gets no bounce. The message and its failed recipients stay
  until the bounce is stored (`outbound_recipients.reported`); its `Message-ID` is always the same, so that trying again
  makes no second one.
- **Log:** every attempt is logged with the recipient's domain only, never the address.
- **Routes:** the domain's MX records in order of preference, or the domain itself without them; a null MX (RFC 7505)
  refuses for good. With `[smtp.relay]`, all mail for other servers goes to that relay instead, over TLS and with
  `AUTH`. Connections of the queue go only to public addresses.

### 10.3 DKIM

Every verified domain of a tenant gets DKIM keys (RFC 6376) of two algorithms, made by the worker and sealed with the
main key in `dkim_keys`: RSA 2048 (selectors `kernoid1`, `kernoid2`, …) and Ed25519 (RFC 8463; `kernoid-ed1`, …).
Mail is signed (`relaxed/relaxed`) with every active key of its `From` domain when it leaves the queue, so Sieve's
replies and bounces are signed too.

- A key is `next`, `active` or `retired`; per domain and algorithm at most one is active and one next.
- A domain's first RSA key is active at once. Every later key – the first Ed25519 key, or one an administrator asks
  for (`domains.manage`; REST, GraphQL, CLI) – is `next` until DNS shows its record. The worker looks every five
  minutes and, in one transaction, retires the active key of that algorithm and activates the new one. Mail is never
  signed with a key whose record is not published.
- Retired keys stay in the table; their records may be removed once mail signed with them has arrived.
- The records of active and next keys are part of the DNS check (10.5).

### 10.4 Transport security

- Without a published policy of the receiving domain, kernoid uses `STARTTLS` whenever offered without checking the
  certificate (opportunistic TLS, RFC 7435); without `STARTTLS`, or if TLS fails to start, it sends in plain text.
- **MTA-STS** (RFC 8461): a domain's policy is fetched over HTTPS (public addresses only, no redirects) and kept in
  `mta_sts_policies` for its `max_age`. In `enforce` mode, kernoid delivers only to MX hosts the policy names, over TLS
  with a certificate valid for that host.
- **DANE** (RFC 7672): when the MX host's TLSA records are DNSSEC-signed, TLS is required and the certificate MUST
  match them; DANE takes precedence over MTA-STS. Only DANE-EE and DANE-TA records count (RFC 7672, 3.1); of the
  digests of one usage and selector only the strongest (RFC 7671, 9). DNSSEC is validated by the resolver. If nobody can
  say whether the MX records are signed – the lookup fails, or signatures do not hold –, the mail waits (RFC 7672, 2.1);
  only where the system's name servers never let anything be validated does DANE not apply. DANE-EE
  names the server's certificate or key, whatever its names and dates; DANE-TA names an authority – a certificate the
  server sends, or the full key that signed its topmost one (RFC 7671, 5.2.3) – that is trusted as a name and a key,
  with the name constraints of its certificate (and its path length when the record names the whole certificate),
  not checked as a CA by itself or for its dates. The chain below it is checked by RFC 5280 – CAs with
  `basicConstraints` and `keyCertSign`, path lengths, name constraints, `serverAuth` where purposes are named – and
  the server's certificate must name the MX host or the domain in a `dNSName` (RFC 6125, RFC 9525). The check runs in
  the TLS handshake.
- The relay is always reached over TLS with a valid certificate; it may be of a private CA of the operator
  (`outbound.ca_roots`), which counts for nobody found through MX records.
- Every TLS connection prefers a post-quantum key exchange (KPR 0006).

### 10.5 DNS checks

For each verified domain, kernoid says what to publish and whether it is published:

| Record | Expected |
|---|---|
| MX | `smtp.hostname` |
| SPF (TXT on the domain) | `v=spf1 mx -all`, or `smtp.spf` if set |
| DKIM (TXT at `<selector>._domainkey.<domain>`) | the public key of each active and next key |
| DMARC (TXT at `_dmarc.<domain>`) | a record (suggested: `v=DMARC1; p=quarantine`) |
| TLSA (at `_25._tcp.<smtp.hostname>`) | `3 1 1` with the key of the certificate the MX shows, and that of a key to follow it (KPR 0024, 1) – optional; right if RFC 7672 has others accept the certificate |

The check reads DNS when asked and changes nothing.

### 10.6 Sieve actions that send

- `redirect` sends the message on with the original sender rewritten by SRS into an address of the account's domain:
  `SRS0=<hash>=<day>=<domain>=<local>@…`, the hash an HMAC-SHA256 in base32 with the installation's secret in
  `srs_secret`, valid for 21 days. The MX takes such an address only from an empty sender and sends the bounce on
  through the queue; an empty sender stays empty.
- `vacation` (RFC 5230) answers each sender at most once in `:days` (default seven), never to mailing lists, automatic
  mail or an empty sender; whom it answered is kept in `sieve_vacation_sent`.

## 11. Access protocols

Every protocol logs in as submission does (10.1): an app password, or the account's password if it needs no second
factor. IMAP and submission also take an access token with the scope `mail` (`OAUTHBEARER`, `XOAUTH2`). The protocols
over HTTP – JMAP, CalDAV, CardDAV, WebDAV – also take a kernoid session or an access token with the scope
`urn:kernoid:data` (KPR 0023, 1), and a username or verified contact address where the tenant allows them
(KPR 0003, 2); IMAP, POP3 and submission take addresses only. Without a login, JMAP and DAV answer `401` with a `Basic`
challenge – but a request from a page's script (`Sec-Fetch-Mode` other than `navigate`, or the header `kernoid-csrf`)
gets a `Bearer` challenge, so that the browser opens no login box. Each protocol sees the account's own mail store
and the stores shared with it (section 12).

### 11.1 JMAP

RFC 8620 and RFC 8621 at `/.well-known/jmap` of every instance host.

- **Capabilities** for mail: core, mail, submission, vacationresponse, websocket, blob (RFC 9404) and principals
  (RFC 9670); calendars, contacts and files are in KPR 0004 and KPR 0005.
- **Methods:** `Core/echo`; `Mailbox/get`, `/changes`, `/query`, `/queryChanges`, `/set`; `Email/get`, `/changes`,
  `/query`, `/queryChanges`, `/set`, `/import`, `/parse`; `Thread/get`, `/changes`; `Identity/get`, `/changes`;
  `EmailSubmission/set`, `/get`; `SearchSnippet/get`; `VacationResponse/get`, `/set`; `Blob/copy`,
  `/upload`, `/get`, `/lookup`; `Principal/get`, `/query`. Result references follow RFC 8620, 3.7.
- **Limits:** 500 objects in one `*/get`, and in one `*/set`, `*/copy` or `*/import` – created, changed and destroyed
  together, for every type (`requestTooLarge` before anything is written). A call names at most 500 properties.
- **Memory:** what a request holds at one time – the values its result references copy, the contents its methods load and
  the answers collected so far – has one budget: twice the largest message (`mail.max_message_size`), at least 64 MiB. It
  is counted before anything is copied or loaded. A method that would go over it answers `requestTooLarge`, one object of
  a `*/set` `tooLarge`; so does every call after answers that used it up. A client asks for less at once.
- **Attachments** of an email together have at most `maxSizeAttachmentsPerEmail` bytes, the size of the largest message; a
  blob attached twice counts twice.
- **What a client gives** is kept or refused, never left out: a property that is unknown, contradicts another one or has
  the wrong type answers `invalidProperties` and is named there (RFC 8620, 5.3). `Email/set` writes the `bodyStructure`
  as given, up to 16 levels deep and 1000 parts, and header fields in each form of RFC 8621, 4.1.2.
- **`onSuccessUpdateEmail`** and `onSuccessDestroyEmail` name submissions (RFC 8621, 7.5): those this call created or
  took back; others are ignored. To take one back needs the right to send as the account, as seeing it does.
- **States** are the account's `modseq` (section 6), one for all types. `*/queryChanges` and `Identity/changes` answer
  `cannotCalculateChanges`.
- **`ifInState`** (RFC 8620, 5.3) is checked in the transaction of the call's first change, which holds the store's row as
  every change does; so of several calls that want the same state one gets it, and nobody comes in between. A call that
  finds another state answers `stateMismatch` and has changed nothing: grants (`shareWith`), which are not kept in the
  store, are written after a change of it. A change that was rolled back does not count as the first. This holds for
  mail, calendars, task lists and contacts (KPR 0004) and files (KPR 0005).
  - No lock is held for the whole call: a call may have 500 objects, whose contents are read from and written to object
    storage, and deliveries and other clients would wait for it. As every change takes the same lock as without
    `ifInState`, and one at a time, calls cannot block each other.
  - Every object is then a change of its own, as RFC 8620 has it: what others change after the first one does not stop
    the rest. For events, tasks and contacts, KPR 0004, 8.2 says what becomes of two changes of the same object.
  - `ifFromInState` of a `*/copy` is checked again once all originals are read, before the first copy is made, and
    `destroyFromIfInState` like `ifInState` of the implicit `*/set`.
  - `EmailSubmission/set` looks at the state once: sending is no change of the store.
- **Queries** filter and sort in kernoid; text is found through the index of 13.1. The filter `header` (RFC 8621,
  4.4.1) reads the messages: one query opens at most 2000 that the rest of the filter leaves open, and answers
  `unsupportedFilter` beyond. A condition or sort a type does not know is refused (`unsupportedFilter`,
  `unsupportedSort`), never left out.
- **One skeleton** serves every type (`kernoid-jmap`, module `method`, which also says how a type is added): ids a
  `*/get` names twice are answered once, `#<creation id>` stands for an id in every method of the request, and members
  of a `*/set` answer without content are null.
- **Blobs:** an email's blob is its raw message; each body part has a blob of its own (`p-<email>-<n>`, numbered in
  the order of the parts, the top part first). Uploads are kept a day (`jmap_uploads`, in object storage)
  and are their uploader's alone until something uses them (KPR 0005, 5).
- **Identities** are the account's addresses with its display name, and in the account's own store also the addresses
  of groups whose members may send as them (10.1), with the group's name. They cannot be changed.
- **EmailSubmission** sends a stored email with the checks of 10.1: to local recipients at once, to others through the
  queue. Each submission is a row in `email_submissions` with its `send_at` and `undo_status`.
- **Held submissions** (RFC 8621, 7): a submission with `HOLDFOR` or `HOLDUNTIL` (RFC 4865, `FUTURERELEASE` in
  `submissionExtensions`) is held for at most 60 seconds (`maxDelayedSend`). It is checked at once, its message kept
  sealed in object storage (`submissions/<id>`), and it is `pending` until `send_at` – nothing is delivered or queued.
  Until then the owner may set `undoStatus` to `canceled`; the message then becomes garbage. A job of the
  queue (KPR 0018), added in the transaction that holds it and due at `send_at`, sends it and sets it `final` – with
  the row leased, so that it does not go out twice; a schedule looks every minute for submissions left behind. A
  recipient who is gone by then gets a bounce to the sender, the others get the message; if storage fails, it stays
  `pending` and is tried again, and one that fails holds up no other. A submission sent at once is `final` from the
  start.
- **`\Deleted`** is no keyword in JMAP: emails marked with it are shown without it, and setting or removing `$deleted`
  is refused (`invalidProperties`). **OPEN:** whether such emails should be hidden instead (RFC 8621, 4.1.1).
- **Push:** an EventSource stream (`/jmap/eventsource`) sends a `StateChange` whenever a state moves – of the
  account's own stores or of those shared with it (KPR 0019, 10.4) –, as does JMAP over WebSocket (RFC 8887, `/jmap/ws`),
  which also carries requests. Every change to an account's mail,
  files, calendars, contacts or notifications notifies PostgreSQL's channel `kernoid_feed` (`NOTIFY`, the account's id)
  in its transaction, so that any process serving a stream hears of it (`kernoid_store::feed`). Push subscriptions are
  KPR 0019.
- **VacationResponse** (RFC 8621, 8) reads and changes the account's vacation response (9.1).
- **Original view:** `/jmap/view/{account}/{blob}` serves an HTML email as its sender laid it out, as a page of its
  own in a sandbox: its styles and embedded images, no scripts, no forms, nothing loaded from elsewhere. The server MUST
  write the page anew from elements and attributes it knows. Links lead to a page of the web app first, which says where they go.

### 11.2 IMAP

IMAP4rev2 (RFC 9051) and IMAP4rev1 (RFC 3501), on port 143 with `STARTTLS` and 993 with implicit TLS, in the process
role `imap` (part of `all`) when `[imap]` is configured. Login only over TLS (`LOGIN`, `AUTHENTICATE PLAIN`); without
certificates there is no IMAP.

- Commands are read with their literals – synchronizing, `LITERAL+` and binary – under limits (a line or a non-message
  literal 64 KiB, a message up to `mail.max_message_size`; before the login a whole command 64 KiB). `FETCH` sections
  are byte ranges of the stored message.
- **Extensions:** `IDLE`, `MOVE`, `UIDPLUS`, `CONDSTORE`, `QRESYNC`, `ENABLE`, `NAMESPACE`, `SPECIAL-USE`,
  `LIST-EXTENDED`, `LIST-STATUS`, `ESEARCH`, `SEARCHRES`, `WITHIN`, `BINARY`, `MULTIAPPEND`, `LITERAL+`, `SASL-IR`,
  `UTF8=ACCEPT`, `ID`, `UNSELECT`, `STATUS=SIZE`, `CHILDREN`, `ACL` and `RIGHTS=` (12.2), `SORT`, `SORT=DISPLAY`,
  `THREAD=REFERENCES`, `THREAD=ORDEREDSUBJECT`, `QUOTA` and `QUOTA=RES-STORAGE`. Before login: `AUTH=PLAIN`,
  `AUTH=OAUTHBEARER` and `AUTH=XOAUTH2` over TLS; `STARTTLS` and `LOGINDISABLED` without.
- **Mailboxes:** the hierarchy separator is `/`; a mailbox's name is its path in the tree, and the inbox is `INBOX`
  wherever it lies. `CREATE` makes missing parents; `DELETE` removes the mailbox's emails (an email in no other mailbox
  is destroyed) and refuses a mailbox with children.
- **Flags** are JMAP keywords: `\Seen` is `$seen`, `\Flagged` `$flagged`, `\Answered` `$answered`, `\Draft` `$draft`;
  they belong to the email and are the same in every mailbox it is in. `\Recent` is never set.
- **`\Deleted`** belongs to the email in one mailbox: `STORE` sets it in the selected mailbox only, and `EXPUNGE` removes
  from a mailbox only what is marked there (and destroys an email that is in no other). `COPY` and `MOVE` do not carry it
  along, so that a client that moves by `COPY`, `STORE` and `EXPUNGE` never leaves a copy marked for deletion; copying an
  email to a mailbox it is in already removes the mark there. The mark changes the email's `MODSEQ` in that mailbox and
  wakes other sessions; the journal of section 6 does not have it, as JMAP does not show it.
- **UIDs** are those of section 3; `MODSEQ` is the email's modification sequence in the mailbox, `HIGHESTMODSEQ` the
  account's state; `VANISHED` reads `mailbox_expunged`.
- **Access is checked again** with every command, and before a session that waits is told anything: an account that was
  deactivated or lost its mail, or that may no longer read the mailbox selected, gets `BYE`; rights that changed count at
  once. POP3 and submission check the account the same way.
- `STORE` with `UNCHANGEDSINCE` compares in the transaction that changes the flags, so that of two sessions one is told
  `MODIFIED`.
- `IDLE` waits for the same notifications as JMAP push, and ends with the login it was opened with, as a stream does (KPR
  0019, 10.4). A session silent for `imap.timeout_seconds` (30 minutes) is
  logged out.
- `SEARCH` evaluates its criteria in kernoid on the selected mailbox, text through the index of 13.1; only `HEADER`
  reads the messages.
- `SORT` (and `SORT=DISPLAY`) and `THREAD` (RFC 5256) work on the summaries: `REFERENCES` gives kernoid's threads
  (section 5), each oldest first as one chain; `ORDEREDSUBJECT` groups by base subject.
- `QUOTA` (RFC 9208): one root, `""`, for all of the account's mailboxes, `STORAGE` in KiB; none without a quota.

### 11.3 POP3

RFC 1939 with `CAPA`, `STLS` and `SASL PLAIN` (RFC 5034), on ports 110 and 995 when `imap.pop3_listen` or
`imap.pop3_tls_listen` is set (off by default), in the `imap` role. It serves the inbox only, as it was at login.
`UIDL` is the email's id; messages marked with `DELE` leave the inbox at `QUIT` (an email in no other mailbox is
destroyed). Every command checks that the login stands; once it has ended the session closes, and nothing is deleted.

## 12. Sharing and administration

### 12.1 Shared mailboxes

A **shared mailbox** is an account of the kind `shared` (`account.shared_added`, `accounts.kind`): addresses, a mail
store, a quota and Sieve scripts like any account, but no password, app passwords, second factors or provider links –
every way of logging in refuses it. People reach it through grants (12.2). Renaming, addresses, deactivating and
quotas are those of accounts.

### 12.2 Access

Grants are events on the owning account (`account.mail_access_set`, `account.mail_access_removed`), projected into
`mail_access`. A grant names

- the **grantee:** an account or a group of the same tenant; a group's members have the access while they are members;
- the **scope:** the whole store, or one mailbox of it (not its children);
- the **rights**, as IMAP ACL rights (RFC 4314): `l` see the mailbox, `r` read, `s` keep `\Seen`, `w` other keywords,
  `i` add emails, `p` post (unused), `k` create mailboxes in it, `x` delete or rename it, `t` delete emails
  (`\Deleted`), `e` expunge, `a` change the access;
- **send as**, for the whole store only: the grantee may send from the owner's addresses (submission, JMAP
  `EmailSubmission`).

A user's rights on a mailbox are the union of the grants for the whole store and for that mailbox, to them and to
their groups; the owner has every right. JMAP's `myRights` follow: `mayReadItems` = `r`, `mayAddItems` = `i`,
`mayRemoveItems` = `t` and `e`, `maySetSeen` = `s`, `maySetKeywords` = `w`, `mayCreateChild` = `k`, `mayRename` and
`mayDelete` = `x`, `mayAdmin` = `a`, `maySubmit` = send as.

**Who may grant:** an administrator with `accounts.manage`, for any shared mailbox of the tenant and for every account
that holds no permission the administrator lacks (12.3); the owner, for its own
store; a user with `a` on a mailbox, for that mailbox. Only administrators grant on a shared mailbox's whole store, and
only they grant send as. A grant on a mailbox that is later destroyed has no effect until it is removed.

How the protocols show it:

- **JMAP:** the session lists every store the user may use besides its own (`isPersonal: false`; `isReadOnly` when no
  right allows a change), with `urn:ietf:params:jmap:submission` when it may send as the owner. Methods check rights
  per mailbox: a user sees only mailboxes with `l` and emails in a mailbox with `r`. The owner shares single mailboxes
  with `shareWith` (RFC 9670, 4): principal id → MailboxRights with `mayShare` (`a`), shown only to who may share.
- **Principals** (RFC 9670): `Principal/get` and `Principal/query` list the people and groups of the caller's tenant,
  for every type that is shared.
- **IMAP:** stores shared with the user are in the shared namespace `Shared/<address of the owner>/…`. `ACL`
  (RFC 4314) shows and changes grants per mailbox (`MYRIGHTS`, `GETACL`, `LISTRIGHTS`, `SETACL`, `DELETEACL`);
  identifiers are addresses of accounts and `$<group name>` for groups. The rights of a whole-store grant appear on
  each mailbox; `SETACL` changes only the grant on that mailbox. Shared mailboxes carry no special use and are always
  subscribed; `COPY` and `MOVE` between stores store the message anew.
- **Submission** accepts an owner's addresses in `MAIL FROM` and `From` from a grantee with send as.

### 12.3 Administration API

Everything the CLI does with mail is also in the administration API (REST and GraphQL, KPR 0001) with KPR 0001's
permissions: `accounts.manage` for an account's mail (quota, mailboxes, Sieve scripts, access, importing messages) and
for shared mailboxes; `tenant.manage` for the tenant's default quota; `instance.read` for the queue of outgoing mail.

**What an account keeps is as well guarded as its password.** Everything through which an administrator, or someone
they choose, gets at the mail of another person needs, besides `accounts.manage`, every permission that account holds,
as setting its password does (KPR 0001, 7.4): giving access, listing, saving and choosing Sieve scripts, exporting a
mailbox, importing into it. Quota, names and sizes of mailboxes and the list of who has access tell nothing of the mail
and need `accounts.manage` alone; so do taking access away, removing a script and choosing none, which open nothing.
Shared mailboxes belong to the tenant and nobody logs in to them: whatever roles they hold through a group, `accounts.manage`
suffices. The same holds for one's own account. The check is made again in the transaction that gives access.

Users see and change their own: the stores shared with them and the access to their own store.

## 13. Search, retention, import and export

### 13.1 Search

Message text is searched with PostgreSQL's full-text search.

- Each email has `body_search`, a `tsvector` of its text parts (HTML as text) and the names of its attachments, from
  at most 512 KiB of text, made at import with the configuration `simple`: lower case, no stemming.
- The vector holds the words of the text; it is protected like the summary (section 1), not sealed by kernoid.
- A text search matches whole words and word prefixes, every word of the query. JMAP `body` and IMAP `BODY` use the
  index; JMAP `text` and IMAP `TEXT` also look at subject and addresses; `from`, `to`, `cc`, `bcc` and `subject` look
  at the summary. IMAP `HEADER` reads the messages.
- `SearchSnippet/get` marks the words found in subject and preview.

### 13.2 Retention

A tenant may have emails in its accounts' Trash and Junk removed after some days (`tenant.mail_retention_set`, per
role; none by default). An account may set its own days for its Trash (`trash_retention_days`, section 2), which take
precedence. The days count from when an email entered the mailbox (`email_mailboxes.added_at`). The worker removes
such emails from the mailbox, one process at a time; an email in no other mailbox is destroyed.

### 13.3 Import and export

A mailbox is exported and imported as **mbox** (mboxrd: lines starting with `From ` quoted with `>`).

- The `From ` line carries the sender and the time of receipt; an import sets the received time from it.
- Keywords travel in headers added at export and read and removed at import: `Status: RO` for `$seen`, `X-Status`
  with `A` (`$answered`), `F` (`$flagged`), `T` (`$draft`) and `D` (`\Deleted` in this mailbox), and `X-Keywords` for the
  others.
- Operators export and import with the CLI (a whole account as one mbox file per mailbox); administrators with the API
  (`accounts.manage` and what the account holds, 12.3), one mailbox at a time.

## 14. Decisions

- Summaries (subject, preview) stay readable in PostgreSQL: sealing them would rule out sorting and searching there.
- An email is stored once per account, also when many accounts of a tenant receive it: each copy can be removed,
  encrypted and counted by itself.
- Encryption of an account's emails with a key of its own is end-to-end encryption (KPR 0006).

## Security considerations

- Only `CRLF . CRLF` ends a message after `DATA`, against SMTP smuggling.
- `Authentication-Results` headers claiming kernoid's host name are not trusted when they arrive.
- Submission and IMAP logins happen only over TLS; a password alone does not get around a second factor the account
  needs – such accounts use app passwords or tokens.
- The original view of HTML mail is served in a sandbox without scripts, forms or remote content.
- The queue connects only to public addresses; MTA-STS and DANE are honoured, DANE first.
- The queue's log names recipients' domains, never addresses.
- Mail summaries and the search vector are not sealed by kernoid (section 1).

## Open questions

- What a client is told about emails of a store shared only in part: `*/changes` names ids it cannot read, which then
  answer `notFound`.
- Moving JMAP queries into SQL for very large mailboxes: from which size it pays off has to be measured.

## References

- RFC 1939 – POP3; RFC 5034 – POP3 SASL
- RFC 3464 – Delivery Status Notifications
- RFC 3501 – IMAP4rev1; RFC 9051 – IMAP4rev2; RFC 7162 – CONDSTORE/QRESYNC; RFC 4314 – IMAP ACL; RFC 5256 – SORT and
  THREAD; RFC 9208 – IMAP QUOTA
- RFC 4865 – SMTP FUTURERELEASE
- RFC 5228 – Sieve; RFC 5230 – Sieve Vacation; RFC 5429 – Sieve Reject
- RFC 5321 – SMTP; RFC 6409 – Message Submission; RFC 8314 – Cleartext Considered Obsolete
- RFC 6376 – DKIM; RFC 8301, RFC 8463 – DKIM algorithms
- RFC 7208 – SPF; RFC 7489 – DMARC; draft-ietf-dmarc-dmarcbis; RFC 8617 – ARC; RFC 8601 – Authentication-Results
- RFC 7435 – Opportunistic Security; RFC 7505 – Null MX; RFC 7672 – SMTP DANE; RFC 8461 – MTA-STS
- RFC 7628 – SASL OAUTHBEARER
- RFC 8620 – JMAP; RFC 8621 – JMAP Mail; RFC 8887 – JMAP over WebSocket; RFC 9404 – JMAP Blob; RFC 9670 – JMAP Sharing
- KPR 0001, KPR 0003, KPR 0004, KPR 0005, KPR 0006, KPR 0019, KPR 0023
