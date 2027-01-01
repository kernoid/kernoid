---
title: Mail
nav_order: 5.7
permalink: /mail/
---

# Mail

Every account has a mail store: mailboxes, emails and threads. kernoid receives mail for its tenants' domains as
their MX, sends their mail, and serves it to mail programs over JMAP, IMAP and POP3. The design is
[KPR 0002](https://github.com/kernoid/kernoid/blob/main/kpr/0002-mail-data-model.md).

## Receiving mail

1. Configure `[smtp]` with `hostname` – the name the MX records will point to – and run a process with the role `smtp`
   (part of `all`). It listens on `smtp.listen`, port 25 by default.
2. Give kernoid certificates (`mail.tls`, `http.tls` or `http.acme`): they then serve `STARTTLS`. Without them, mail
   arrives unencrypted, and kernoid says so in its log.
3. For each verified domain of a tenant, publish an MX record pointing to that host name:

   ```
   firma.example.  3600  IN  MX  10 mail.example.org.
   ```

kernoid accepts mail only for addresses it knows and refuses the rest at `RCPT TO`, so that nobody gets a bounce
later; it relays nothing. A message is stored for every recipient before kernoid answers – there is no queue for
incoming mail.

| Address | Delivered to |
|---|---|
| an account's address or alias | the account |
| the same with a subaddress, `alice+news@…` | the account |
| a group's address | every active member of the group, each once |

Groups get addresses with `PUT /v1/groups/{id}/addresses/{address}` (needs `groups.manage`); an address belongs to one
account or one group in the whole installation. With `PUT /v1/groups/{id}/send-as` (`{"enabled": true}`, or the switch
under Administration → Groups) the members may also **send as the group**: its addresses appear among their identities
in JMAP and submission accepts them – mail programs set them as the sender themselves.

The client's address must reach kernoid unchanged – every check depends on it. Behind a TCP load balancer, switch on
its PROXY protocol (version 1 or 2: HAProxy `send-proxy-v2`, nginx `proxy_protocol on`, most cloud balancers) and name its
addresses in `mail.trusted_proxies`. From these addresses kernoid then takes **only** connections that begin with the
header – for SMTP, submission, IMAP and POP3 alike –, so name only machines that always send it. Anyone else who sends one
is not believed.

## Checks and spam

kernoid checks iprev, SPF (for `HELO` and `MAIL FROM`), DKIM, ARC and DMARC, and writes the results into an
`Authentication-Results` header. `Authentication-Results` headers that claim kernoid's host name are removed from
incoming mail first.

- A message failing DMARC from a domain with `p=reject` is refused; with `p=quarantine` it goes to Junk.
- A basic filter adds up a score and files mail at `smtp.junk_score` (5) or above in Junk. Every test that counted is
  named in the `X-Spam-Status` header:

| Test | Score |
|---|---|
| `SPF_FAIL` / `SPF_SOFTFAIL` | 3 / 1.5 |
| `SPF_HELO_FAIL` (bounces, which have no sender to check) | 2 |
| `DKIM_FAIL` (a signature fails and none passes) | 1 |
| `DMARC_FAIL` (policy `none`) | 2 |
| `IPREV_FAIL` | 1 |
| `MISSING_MESSAGE_ID`, `MISSING_DATE` | 1 each |
| `MISSING_FROM` | 2 |
| `FROM_LOCAL_UNAUTHENTICATED`: the sender claims a domain kernoid serves, and neither DMARC nor an aligned DKIM signature or SPF result backs it | 5 |

A message whose `Message-ID` the account received in the last seven days is skipped as a duplicate. That also makes
it safe for the sending server to retry: when a recipient cannot be stored for now (quota, a database error), kernoid
answers `451`/`452` for the whole message.

## Sieve

An account's active [Sieve](https://www.rfc-editor.org/rfc/rfc5228) script decides where its mail goes. kernoid
carries out `keep`, `fileinto` (also `:create`, with `/` between the names of nested mailboxes), `discard` and flags;
`redirect` and `vacation` go out through the queue – a redirect keeps the original sender, rewritten with
[SRS](https://en.wikipedia.org/wiki/Sender_Rewriting_Scheme) into an address of the account's domain (so SPF holds
at the next server, and a bounce goes back to the original sender for 21 days; only bounces – mail with an empty
sender – are taken at such an address); a vacation reply at most once per sender within its `:days`. `reject` and `notify` are skipped, and the message is kept.

kernoid's interpreter is its own (`kernoid-sieve`) and takes these capabilities: `fileinto`, `envelope`,
`encoded-character`, `reject`, `ereject`, `imap4flags`, `variables`, `vacation`, `vacation-seconds`, `relational`,
`comparator-i;ascii-numeric`, `body`, `copy`, `date`, `index`, `mailbox`, `subaddress`, `enotify` and `duplicate`.
A script that does not compile is refused with the line and column of the error. A run is bounded – in work, in
actions, in redirects (five addresses) and in variables –; a script that goes beyond keeps the message.

```sh
kernoid mail sieve put <ACCOUNT> lists lists.sieve --activate
```

**Vacation response.** Each account sets its own – on or off, from and to a time, a subject and a text – in the web
app's account page or with JMAP's `VacationResponse` (RFC 8621, 8). While it is on, delivery answers after the
account's script as a Sieve `vacation` does: once per sender within seven days, not to mailing lists, bounces or
other automatic mail, not to what the spam filter flagged or the script discarded.

```sieve
require ["fileinto", "mailbox"];
if header :contains "List-ID" "dev.lists.example" {
    fileinto :create "Lists/dev";
}
```

Users will manage their scripts themselves with ManageSieve and JMAP; for now it is the CLI.

## Quotas

`kernoid account mail-quota <ACCOUNT> <BYTES>` limits how much an account's mail takes; `none` hands it back to the
tenant's default, which `kernoid tenant mail-quota <TENANT> <BYTES>` sets (`none` there for no limit). Mail for an
account at its limit is answered with `452`, so the sending server tries again later. The administration API does
the same (`PUT /v1/accounts/{id}/mail/quota`, `PUT /v1/tenant/mail-quota`).

## Sending mail

Mail programs send through **submission**: port 587 with `STARTTLS`, or port 465 with TLS from the start
(`smtp.submission_listen`, `smtp.submissions_listen`). kernoid offers it only when it has certificates, and lets
programs log in only over TLS (`AUTH PLAIN` or `LOGIN`).

- **App passwords:** a mail program logs in with the account's address and an app password – made in the account
  settings (`POST /v1/account/app-passwords`) or by the operator (`kernoid account app-password add`), shown once.
  The account's own password works too, but only for accounts that need no second factor. Resetting an account's
  second factors removes its app passwords, and so does a
  [new password]({{ '/login/' | relative_url }}#what-a-new-password-ends) unless whoever changes their own keeps them.
  Administrators see an account's app passwords, never the passwords themselves, and remove them
  (`/v1/accounts/<id>/app-passwords`).
- An account sends as its own addresses only: `MAIL FROM` and `From` must be one of them.
- Local recipients get the message at once. Everything else waits in the **queue** in PostgreSQL: a worker delivers
  it to the MX hosts of each domain, tries again after 2, 5, 15 and 30 minutes, then hourly, then every four hours,
  for `smtp.queue_days` (5), and then sends the sender a bounce. `kernoid mail queue` shows what waits.
- **DKIM:** every verified domain gets two keys – RSA (selector `kernoid1`) and Ed25519 (`kernoid-ed1`,
  RFC 8463) – and mail is signed with every active key of its `From` domain as it leaves the queue. The RSA key
  signs at once; any later key waits until DNS shows its record (the worker looks every five minutes) and then
  signs. To change a key, `kernoid tenant dkim-rotate <TENANT> --domain <DOMAIN> [--algorithm ed25519]` (or
  `POST /v1/tenant/domains/{domain}/dkim-rotate`, GraphQL `rotateDkimKey`, "New RSA key" in the administration)
  makes a new one under the next selector (`kernoid2`, …); once its record is published it signs, and the old key
  stops – its record can go a few days later.
- **TLS on the way out:** kernoid uses `STARTTLS` whenever the other server offers it. A domain with signed TLSA
  records (DANE) or an MTA-STS policy in `enforce` mode gets its mail only over TLS with a certificate that matches.
  For DANE, kernoid checks the certificate during the handshake with its own checks of X.509 (DANE-EE: the
  certificate or key the record names; DANE-TA: a chain to the authority the record names, for the MX host or the
  domain).
- **A relay:** where port 25 cannot go out, `[smtp.relay]` hands all mail for other servers to a relay, over TLS
  and with a login.

## DNS records

`kernoid tenant mail-dns <TENANT>` (or `GET /v1/tenant/mail-dns`) lists, for each verified domain, what to publish
and whether it is published:

| Record | Where | What |
|---|---|---|
| MX | the domain | `smtp.hostname` |
| SPF | TXT on the domain | `v=spf1 mx -all`, or `smtp.spf` (for a relay, its SPF include) |
| DKIM | TXT at `<selector>._domainkey.<domain>`, one per key | the keys kernoid made, `v=DKIM1; k=rsa; p=…` and `v=DKIM1; k=ed25519; p=…` |
| DMARC | TXT at `_dmarc.<domain>` | any policy; kernoid suggests `v=DMARC1; p=quarantine` |
| TLSA | TLSA at `_25._tcp.<smtp.hostname>` | `3 1 1 …`, the key of kernoid's certificate; optional, see below |

### DANE for incoming mail

With a TLSA record (DANE, [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672)) other mail servers deliver to kernoid only over
TLS and only to the certificate it names, so that nobody on the way can switch encryption off. It is optional – without
it mail arrives as before –, and it counts only where both the mail domain and the zone of `smtp.hostname` are signed
with DNSSEC; kernoid does not check that they are.

- **What to publish** is in the list above: `3 1 1` – the server's own key, as a SHA-256 digest. kernoid takes it from the certificate
  its mail server shows: that of `mail.tls`, else the one from the ACME CA for `smtp.hostname` (which has to be a domain of
  an instance), else that of `http.tls`. Without a certificate the record is left out.
- **`ok`** means that a server that checks DANE accepts kernoid's certificate, with a record of another form, too.
  **`missing`** is no fault. **`different` is one:** records are published and the certificate matches none, so servers
  that check DANE deliver nothing until it does.
- **The key must stay.** With `[http.acme]` a renewal keeps it, and
  [a new one takes two steps]({{ '/operations/' | relative_url }}#certificates-from-an-acme-ca); the next key's record is
  then in the list, too. Certificates from files (`mail.tls`, `http.tls`) are made elsewhere: see to it that whatever
  renews them keeps the key – in Caddy `reuse_private_keys`, in certbot `--reuse-key`.

## JMAP

Mail programs and web apps reach an account's mail over [JMAP](https://jmap.io) (RFC 8620, RFC 8621) at
`https://<instance host>/.well-known/jmap`. They log in with HTTP Basic – the address and an app password, or the
password of an account without a second factor – or with a kernoid session.

- Mailboxes, emails (read, written, imported, parsed, queried), threads, identities (the account's addresses),
  sending (`EmailSubmission`, through the queue with the same checks as submission; held up to 60 seconds with
  `HOLDFOR`/`HOLDUNTIL` and taken back with `undoStatus: canceled` until then) and the vacation response
  (`VacationResponse`, of the own account).
- Blobs: an email's raw message and each of its parts can be downloaded; an HTML part is also a page of its own at
  `/jmap/view/<account>/<blob>` – its text, structure, styles and embedded images (`cid:`, as `data:`), written anew
  by the server; served with a policy that runs no script, loads nothing from elsewhere and lets
  only the web app frame it. Links lead to `/app/leave.html`, which says where they go; uploads are kept a day. JMAP Blob
  Management (RFC 9404) joins uploads (`Blob/upload`) and reads and looks up blobs (`Blob/get`, `Blob/lookup`);
  `Blob/copy` copies them into another account.
- **Push:** `/jmap/eventsource` sends a `StateChange` as soon as the account's mail – or mail shared with it – changes; over a WebSocket
  ([RFC 8887](https://www.rfc-editor.org/rfc/rfc8887), `/jmap/ws`, subprotocol `jmap`) requests and push share one
  connection (with the session cookie only from a page of the instance).
- **Sharing:** the owner shares a mailbox with `shareWith` ([RFC 9670](https://www.rfc-editor.org/rfc/rfc9670)) –
  people and groups found with `Principal/query`.
- The attachments of one email take together at most `mail.max_message_size` (`maxSizeAttachmentsPerEmail`). The keyword
  `$deleted`, IMAP's mark, is neither shown nor taken.
- What an email, a mailbox or a submission cannot have is refused by name (`invalidProperties`), not left out. A
  `bodyStructure` may be 16 levels deep and have 1000 parts.
- Searching message text (`body`, `text`) uses the full-text index; search snippets mark the words found.
- The filter `header` is in the raw message only: a query that would have to open more than 2000 messages for it is
  refused (`unsupportedFilter`); narrow it with another condition, such as a mailbox or a date.
- Not yet: `ShareNotification`.

## End-to-end encryption

An account can have its mail encrypted so that only it can read what is stored – not the operator, not kernoid
([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md)). It is a setting,
because programs without OpenPGP can no longer read that mail; the tenant may forbid or require it (see
[Administration]({{ '/administration/' | relative_url }})).

- **Keys** are OpenPGP ([RFC 9580](https://www.rfc-editor.org/rfc/rfc9580)), made by the client, never by kernoid:
  `pqc` (v6 with ML-DSA-65+Ed25519 and ML-KEM-768+X25519, [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)) or
  `compatible` (v4 Curve25519, for correspondents whose programs know only v4). The secret key reaches kernoid only as
  copies the client protected (Argon2 with AES-256-OCB) – with a passkey, a recovery code, a device's own secret, or
  for the tenant's recovery key. A new key retires the old one, which still decrypts what was encrypted to it.
- **On arrival** mail is encrypted to the account's key – after Sieve, the spam filter and the malware scan, before
  it is stored – as PGP/MIME with the subject protected ([RFC 9788](https://www.rfc-editor.org/rfc/rfc9788)):
  outside it reads `[...]`. Addresses, date and the ids threads need stay outside. A summary for the apps' lists is
  encrypted to the same key (`kernoid:encryptedSummary`). Mail stored before the switch is encrypted by the worker,
  each email replaced by its encrypted copy; drafts stay as their program wrote them. Mail that arrives encrypted is
  stored as it came.
- **What it costs:** search on the server finds addresses and dates, not text; IMAP and POP3 clients need OpenPGP and
  the account's secret key.
- **Publishing:** the keys in use are in the Web Key Directory – the direct method on the domain itself, the advanced
  one on `openpgpkey.<domain>` (point it at kernoid and give it a certificate) –, and mail an account sends carries an
  `Autocrypt:` header with a `compatible` key (Autocrypt Level 1 knows no post-quantum keys yet).
- **JMAP:** kernoid's extension `https://kernoid.dev/jmap/openpgp` has the account's keys with their copies
  (`OpenPgpKey/get`, `/set`: create with `publicKey` and `copies`, update `retired` or `copies/<label>`; keys are
  never destroyed), the keys of others (`OpenPgpKey/lookup` with `emails`: local accounts, else their domain's Web Key
  Directory, asked by the server over HTTPS) and the settings with the tenant's policy (`E2eSettings/get`, `/set`
  with `mail`). Emails have `kernoid:encrypted` and `kernoid:encryptedSummary`; `Email/import` takes
  `kernoid:encryptedSummary` for mail an app encrypted itself.

## IMAP and POP3

Configure `[imap]` and give kernoid certificates (`mail.tls`, `http.tls` or `http.acme`); a process with the role `imap` (part of
`all`) then listens for IMAP on port 143 (`STARTTLS`) and 993 (TLS). POP3 is off unless `imap.pop3_listen` (110) or
`imap.pop3_tls_listen` (995) is set. Clients log in with the address and an app password – or the password of an
account without a second factor –, or with an access token of kernoid that has the scope `mail` (`OAUTHBEARER`,
`XOAUTH2`; IMAP and submission alike), and only over TLS.

- **IMAP4rev2 and IMAP4rev1** with `IDLE`, `MOVE`, `UIDPLUS`, `CONDSTORE`/`QRESYNC`, `SPECIAL-USE`, `LIST-STATUS`,
  `ESEARCH` and more; the folders are the account's mailboxes, separated by `/`, and the inbox is `INBOX`.
- Flags are the JMAP keywords, so a message read or flagged in one program is read or flagged in all. `\Deleted`
  takes effect with `EXPUNGE`.
- **POP3** sees the inbox only; deleted messages leave it when the client quits.
- `SORT` and `THREAD` sort and group on the server (threads as kernoid threads them), `GETQUOTAROOT` and `GETQUOTA`
  show the account's quota.
- Not yet: renaming `INBOX`.

Mail programs that support Mozilla's autoconfiguration (Thunderbird and others) find these settings by themselves at
`https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml` – served by kernoid at the instance's host, and at
`/mail/config-v1.1.xml` for an `autoconfig.<domain>` name pointed at it. It names `smtp.hostname` and the usual ports
(993 and 143, 465 and 587): kernoid cannot know which ports a container setup publishes.

## Shared mailboxes and access

A **shared mailbox** – `info@`, `support@` – is an account nobody logs in as: it receives mail, has a quota and Sieve
scripts, and people use it through access granted to them.

```sh
kernoid account add-shared <TENANT> info@firma.example --name "Info"
kernoid mail grant <SHARED MAILBOX> '$Support' --rights lrswite --send-as   # every member of the group Support
kernoid mail grant <ACCOUNT> bob@firma.example --rights lr --mailbox inbox  # one mailbox, read only
kernoid mail access <ACCOUNT>
```

- **Rights** are IMAP's (RFC 4314): `l` see the mailbox, `r` read, `s` keep read/unread, `w` other flags, `i` add
  messages, `k` create mailboxes, `x` delete or rename, `t` delete messages, `e` expunge, `a` change the access.
  `lrs` reads, `lrswite` works in a mailbox. A grant is for the whole store or for one mailbox; **send as** (whole
  store only) lets the grantee send from the owner's addresses.
- A grant to a **group** holds for its members while they are members.
- **Mail programs** see shared mail at once: IMAP in `Shared/<address>/…` (with `ACL`: `MYRIGHTS`, `GETACL`,
  `SETACL`), JMAP as further accounts in the session. Submission accepts the owner's addresses with send as.
- **People share their own mail** with colleagues: IMAP `SETACL` on their own mailboxes, or the API
  (`PUT /v1/account/mail/access`). Only administrators grant send as and access to shared mailboxes.
- Not yet: per-user subscriptions to shared folders.

## Search

Message text is found through PostgreSQL's full-text search: each email's text parts and attachment names are
indexed when it arrives. A search matches whole words and word beginnings – `brau` finds *Brauhaus* – and every
word of the query must occur; it is the same for every language (no stemming). Subject and addresses are searched
in what PostgreSQL keeps of each email.

## Retention

A tenant can have Trash and Junk emptied automatically:

```sh
kernoid tenant mail-retention <TENANT> --trash-days 30 --junk-days 14   # `none` keeps them
```

The days count from when an email entered the folder; the worker removes what is older every ten minutes. The API
has `PUT /v1/tenant/mail-retention` (`tenant.manage`).

## Import and export

Mailboxes move as **mbox** files, with read, flagged and answered states and other keywords (in the `Status`,
`X-Status` and `X-Keywords` headers mail programs know):

```sh
kernoid mail export <ACCOUNT> ./alice              # every mailbox, one .mbox file each
kernoid mail import-mbox <ACCOUNT> Archive.mbox --mailbox archive
```

The files, and a folder the command makes, are readable for their owner only. A file without a line that begins with
`From ` is no mbox and is refused.

With Compose, the running container writes nothing but temporary files; a container of its own gets a folder of the
host. The image runs as user 65532, who must be able to write there:

```sh
mkdir -m 700 export && sudo chown 65532 export
docker compose run --rm -v "$PWD/export:/export" kernoid mail export <ACCOUNT> /export/alice
docker compose run --rm -v "$PWD/export:/export:ro" kernoid mail import-mbox <ACCOUNT> /export/Archive.mbox
```

The API does the same per mailbox: `GET` and `POST /v1/accounts/{id}/mail/mailboxes/{mailbox}/mbox` (by id or
role; imports up to 128 MiB – larger files with the CLI). Moving whole accounts from another provider comes with the
migration module.

