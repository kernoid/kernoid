---
title: Configuration
nav_order: 8
permalink: /configuration/
---

# Configuration

kernoid reads one TOML file (`--config <file>` or `KERNOID_CONFIG`). Every key can be set or overridden by an
environment variable: `KERNOID__A__B=value` sets `a.b` – two underscores separate the levels. Values are read as TOML
where they parse (`true`, `10`, `["api"]`), as strings otherwise; a setting that is text takes the value as it is, so a
password may consist of digits. Only in the tables of modules (`[modules.…]`) does text that TOML reads as something
else need quotes of its own: `KERNOID__MODULES__JITSI__APP_ID='"123456"'`. Unknown keys are an error, so a misspelt key does
not go unnoticed. `kernoid check-config` prints what kernoid read, with secrets hidden – of modules the names of the settings only; secrets never appear in logs.

```toml
roles = ["all"]

[http]
listen = "0.0.0.0:8080"
trusted_proxies = ["10.0.0.0/8"]

[database]
url = "postgres://kernoid_app:…@db/kernoid?sslmode=verify-full"
migrate_url = "postgres://kernoid_owner:…@db/kernoid?sslmode=verify-full"

[blob]
kind = "s3"
endpoint = "http://garage:3900"
region = "garage"
bucket = "kernoid"
access_key_id = "…"
secret_access_key = "…"
allow_http = true

[encryption]
main_key = "…"   # 64 hex characters: openssl rand -hex 32
```

A service that is off serves no routes, runs no background work and is not offered in the web app; its tables stay,
so that switching it on later needs no migration. `[smtp]` and `[imap]` need `services.mail`. `GET /v1/services`
tells apps and other servers what an installation runs. **Identity alone** – logins, accounts, OpenID Connect, SAML,
SCIM, the administration – needs nothing but PostgreSQL:

```toml
[services]
mail = false
calendars = false
files = false

[blob]
kind = "database"
```

**Calendars without mail** – where mail is elsewhere – need nothing but PostgreSQL either: `calendars = true`, the others
`false`. Nobody has a mailbox then, also who has the service `mail`; calendars, tasks and contacts work as with mail, but
kernoid sends no invitations, and notices go to the address a person confirmed. Switched on later, mail comes with new
mailboxes, and the calendars stay as they are.

A **relay alone** – the spaces of a program's apps on a small server – needs nothing but PostgreSQL as well: with
only `relay = true` in `[services]`, `[blob] kind = "database"` keeps its originals larger than 64 KiB in PostgreSQL.
`deploy/compose/relay.yaml` runs one. A relay without accounts and without PostgreSQL is a program of its own with its own
configuration: [A relay by itself]({{ '/relay/' | relative_url }}). Only mail and files need object storage
– S3, or [a folder](#objects-in-a-folder) on a single machine.

A service the installation runs can still be switched off for **one tenant** – a plan without files, a tenant that
only logs in: `kernoid tenant service <TENANT> files --enabled false` (or `PUT /v1/tenant/services/files` by an
instance administrator). Its accounts then do not see it; what they keep there stays until it is switched on again.

## Keys

| Key | Default | Meaning |
|---|---|---|
| `roles` | `["all"]` | what this process does: `api` (HTTP), `worker` (background work), `smtp` (the MX and submission), `imap` (IMAP and POP3), `ldap` (the directory), `all` |
| `services.mail` | `true` | mail: the mail store, SMTP, IMAP and POP3, JMAP Mail, Sieve, mail programs' autoconfiguration, the Web Key Directory ([KPR 0008](https://github.com/kernoid/kernoid/blob/main/kpr/0008-suite-and-building-blocks.md), 4) |
| `services.calendars` | `true` | calendars, tasks and contacts: JMAP, CalDAV, CardDAV, scheduling – in the accounts' mail stores, with or without `services.mail` |
| `services.files` | `true` | files: file stores, drives, WebDAV, JMAP FileNode, links |
| `services.relay` | as `services.files` | the relay of end-to-end encrypted spaces ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md), 14) – where vaults live (6) –, served by the role `api` below `/relay/<program>/v2/` |
| `services.notifications` | `true` | notifications ([KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md)): the inbox, preferences, programs' notices, delivery by push and by mail (through the queue, or `mail.notification_relay`; only with `mail.notification_from`) in the role `worker` – see [Notifications]({{ '/notifications/' | relative_url }}) |
| `relay.domains` | `["kernoid"]` | the programs whose spaces the relay keeps, by the scheme of their signed requests – add the scheme of each program whose apps keep spaces here |
| `relay.open_for_tenant` | – | the id of a tenant: anyone may found a space, kept for that tenant – for a relay that is all an installation does. The tenant cannot be deleted while it is named here; if it was deleted before, the relay says so in the log and is open for no one. Without it, only accounts of the installation found spaces (with their session or app token in `kernoid-session`), for their tenants |
| `http.listen` | `0.0.0.0:8080` | address and port to listen on |
| `http.tls.certificate`, `http.tls.key` | – | PEM files; with them kernoid serves HTTPS itself (TLS 1.2 and 1.3, HTTP/2); read again within a minute when they change. kernoid's user must be able to read them ([Operations]({{ '/operations/' | relative_url }}#files-and-the-containers-user)) |
| `http.trusted_proxies` | `[]` | addresses or networks of reverse proxies whose forwarded headers are believed ([Operations]({{ '/operations/' | relative_url }}#tls-and-reverse-proxies)) |
| `http.forwarded_headers` | `x-forwarded` | which headers those proxies set: `x-forwarded` (`X-Forwarded-For`, `-Host`, `-Proto`) or `forwarded` (RFC 7239); the others are not read |
| `http.metrics_listen` | – | serve Prometheus metrics at `/metrics` on this address – an internal one, it is not protected |
| `http.login_ui` | – | the login UI is built into kernoid and served at `/login`; for development, a directory with a build of it (`web/login/dist`) to serve instead |
| `http.web_app` | – | the same for the web app (mail, calendar, contacts, files, account, administration) at `/app` (`web/app/dist`) |
| `http.public_scheme` | `https` | how instances are reached from outside; `http` only for trying kernoid out. Issuer and links are built from it and the instance's primary domain |
| `http.public_port` | – | the port instances are reached on from outside, if not the scheme's own – e.g. `8080` when trying kernoid out; issuer and links (OpenID Connect, JMAP) name it |
| `database.url` | required | connection URL of the runtime role |
| `database.migrate_url` | – | connection URL of the role that owns the schema and runs `kernoid migrate`; leave out only if the runtime role owns the schema – then it could change events |
| `database.max_connections` | `10` | |
| `database.statement_timeout_ms` | `30000` | longest time one statement may run; `0` for no limit |
| `database.idle_in_transaction_timeout_ms` | `10000` | longest time a transaction may stay open without a statement; `0` for no limit |
| `database.schema` | `public` | the schema of kernoid's tables – for a program that builds kernoid in and keeps its own tables in the same database ([Building on kernoid]({{ '/building-on-kernoid/' | relative_url }})); it must exist, owned by the role of `migrate_url` |
| `blob.kind` | required | `s3`; `folder` – files below one directory, for an installation [on a single machine](#objects-in-a-folder); `database` – objects in PostgreSQL, up to 64 MiB each, only with `services.mail` and `services.files` off (identity alone keeps nothing but pictures of accounts; a relay may keep its large originals there); or `memory` (lost on exit – for tests only) |
| `blob.endpoint` | – | S3 endpoint URL; leave out for AWS |
| `blob.region` | `us-east-1` | |
| `blob.bucket`, `blob.access_key_id`, `blob.secret_access_key` | required for `s3` | |
| `blob.allow_http` | `false` | allow an endpoint over plain HTTP, e.g. object storage on the same host |
| `blob.path` | required for `folder` | the directory, an absolute path; made if it is not there, readable by kernoid's user alone |
| `encryption.main_key` | required | 64 hex characters (256 bit); wraps the tenant keys and the signing keys |
| `encryption.previous_main_keys` | `[]` | earlier main keys, only to read what `kernoid keys rewrap` has not sealed again yet |
| `modules.<name>.enabled` | `false` | switches a compiled-in module on for the installation; the rest of the table is the module's own configuration |
| `outbound.allow_private_networks` | `false` | let kernoid reach identity providers and back-channel logout URIs at private, loopback and link-local addresses and over plain HTTP – for an own Keycloak in the network; only where the tenants are trusted with that. These requests then also use the proxies of the environment |
| `outbound.trust_proxy` | `false` | for an installation that reaches the internet only through a proxy: send these requests – to identity providers, back-channel logout, status and trusted lists, Web Push, Web Key Directory, MTA-STS – through the proxy the environment names (`HTTPS_PROXY` or `ALL_PROXY`, an HTTP proxy that takes `CONNECT`). **The proxy must then refuse names that resolve to private, loopback and link-local addresses:** it resolves them, kernoid cannot see where they lead. kernoid itself still sends only HTTPS and refuses URLs, redirects too, whose host is `localhost` or an address that is not public. Hosts in `NO_PROXY` are reached directly and checked in full, as without this setting – which without it is how all of them go, never through a proxy |
| `outbound.ca_roots` | – | a file with further root certificates (PEM, one or more), those of a private CA, to trust besides the system's: for every HTTPS request kernoid makes and for `smtp.relay` and `mail.notification_relay` ([below](#certificates-of-a-private-ca)). Read at the start |
| `http.acme.contact` | `[]` | contact URIs for the ACME CA, e.g. `mailto:ops@example.org` |
| `http.acme.terms_agreed` | `false` | must be `true` to use ACME: you agree to the CA's terms of service |
| `http.acme.directory` | Let's Encrypt | the CA's ACME directory URL |
| `http.acme.http_listen` | `0.0.0.0:80` | where the CA's HTTP-01 requests arrive; other requests there are redirected to HTTPS |
| `http.acme.renew_days` | `30` | renew a certificate this many days before it ends |
| `http.acme.ca_root` | – | a further root certificate (PEM) to trust for the ACME CA alone – for a test CA, or one of your own |
| `oidc.key_rotation_days` | `90` | a signing key signs this long, then the worker rotates it; `0` turns rotation off |
| `oidc.key_publish_hours` | `24` | a new signing key is published this long before it signs |
| `oidc.retired_key_days` | `30` | a key that no longer signs stays published this long (at least an hour) |
| `mail.max_message_size` | `52428800` | largest message accepted, in bytes (50 MiB) |
| `mail.notification_from` | – | the sender of kernoid's own messages – registration codes – on a domain kernoid sends for; without it, people register only with identity providers |
| `mail.notification_relay.host`, `.port` (`587`), `.implicit_tls`, `.username`, `.password` | – | without `services.mail` (identity alone): the relay kernoid's own messages go out through, over TLS with a valid certificate; with the service `mail` they go through its queue |
| `mail.tls.certificate`, `mail.tls.key` | – | PEM files for SMTP, submission, IMAP and POP3, e.g. those of a reverse proxy such as Caddy; read again within a minute when they change. Without them: ACME's certificates, else `http.tls` |
| `mail.trusted_proxies` | `[]` | load balancers (addresses or networks) in front of SMTP, submission, IMAP and POP3 that name the client by the PROXY protocol, version 1 or 2; from them the header is required, from anyone else it is not understood |
| `mail.changes_kept_days` | `30` | how long the journal of mail changes is kept; a client away longer (JMAP, IMAP) loads the mailbox anew – the journals of calendars, contacts and files as well |
| `files.max_file_size` | `10737418240` | largest file accepted, in bytes (10 GiB); content streams to object storage in parts |
| `files.versions_kept` | `10` | earlier contents kept per file |
| `login.leaked_passwords` | – | a file of leaked passwords; a new password in it is refused. SHA-1 hashes in hex, one a line, sorted, each maybe followed by `:` and a count. It is read on this machine; nobody else is asked |
| `limits.mail_per_account` | `2000` | recipients an account sends mail to in a day (UTC); this and the other `limits`: `0` for no limit, see [Limits]({{ '/administration/' | relative_url }}#limits) |
| `limits.mail_per_tenant` | `0` | the same for all accounts of a tenant together |
| `limits.refused_recipients` | `50` | recipients refused for good in an hour, after which the account's sending is blocked – for an hour, doubling up to a day |
| `limits.link_uploads` | `500` | files added through one public link in an hour |
| `limits.anonymous_burst`, `limits.anonymous_per_second` | `600`, `10` | requests without a login from one client address: at once, and in the long run. **Behind a proxy**, list it in `http.trusted_proxies`, or all clients count as one |
| `smtp.hostname` | – | receiving mail is on when `[smtp]` is set: the host name the tenants' MX records point to, used in the greeting and in `Received` and `Authentication-Results` |
| `smtp.listen` | `0.0.0.0:25` | where the MX listens (process role `smtp`) |
| `smtp.submission_listen` | `0.0.0.0:587` | submission with `STARTTLS`; only with certificates |
| `smtp.submissions_listen` | `0.0.0.0:465` | submission with TLS from the start; only with certificates |
| `smtp.max_recipients` | `100` | recipients per message |
| `smtp.max_connections` | `1000` | sessions at once; more connections wait |
| `smtp.max_received` | `50` | more `Received` headers than this means a loop: refused |
| `smtp.junk_score` | `5.0` | mail with at least this spam score goes to Junk |
| `smtp.timeout_seconds` | `300` | how long the server waits for a command or data |
| `smtp.queue_days` | `5` | how long outgoing mail is tried before it bounces |
| `smtp.spf` | – | the SPF record the DNS check suggests instead of `v=spf1 mx -all`, e.g. with a relay's `include:` |
| `smtp.relay.host`, `smtp.relay.port` | –, `587` | hand all mail for other servers to this relay, over TLS with a valid certificate |
| `smtp.relay.implicit_tls` | `false` | TLS from the start (port 465) instead of `STARTTLS` |
| `smtp.relay.username`, `smtp.relay.password` | – | the login at the relay |
| `imap.listen` | `0.0.0.0:143` | mail clients are served when `[imap]` is set (process role `imap`): IMAP with `STARTTLS`; only with certificates |
| `imap.tls_listen` | `0.0.0.0:993` | IMAP with TLS from the start |
| `imap.pop3_listen`, `imap.pop3_tls_listen` | – | POP3 with `STLS` and with TLS from the start, e.g. `0.0.0.0:110` and `0.0.0.0:995`; off unless set |
| `imap.max_connections` | `5000` | sessions at once per listener; more connections wait |
| `imap.timeout_seconds` | `1800` | a session that says nothing this long – `IDLE` included – is logged out |
| `ldap.listen` | `0.0.0.0:389` | the directory is served when `[ldap]` is set (process role `ldap`, [Directory]({{ '/directory/' | relative_url }})): LDAP with `StartTLS`; only with certificates |
| `ldap.tls_listen` | `0.0.0.0:636` | LDAPS |
| `ldap.max_connections` | `1000` | sessions at once per listener |
| `ldap.timeout_seconds` | `300` | a session that says nothing this long is closed |
| `ldap.max_entries` | `5000` | the most entries one search returns |
| `log.filter` | `RUST_LOG`, else `info` | comma-separated directives: a level (`trace`, `debug`, `info`, `warn`, `error`, `off`) for everything else, `target=level` for a target and those below it (the longest target decides), a target alone for all its levels – e.g. `info,kernoid_smtp=debug,sqlx=warn`; filters of spans and fields are not supported. `hickory_net::dnssec` and `rustls_platform_verifier` log only when a directive names them: kernoid says itself what follows from what they report |
| `log.format` | `text` | `text` or `json`; text has colours on a terminal, unless `NO_COLOR` is set |
| `log.otlp_endpoint` | – | send traces to an OpenTelemetry collector over OTLP/HTTP (binary protobuf), e.g. `http://otel-collector:4318/v1/traces`; `OTEL_RESOURCE_ATTRIBUTES` adds to the resource |

{: .warning }
Without `encryption.main_key` the content in object storage cannot be read again. Keep a copy apart from the database
and the object storage.

The same as environment variables, e.g. for a container:

```sh
KERNOID__DATABASE__URL=postgres://…
KERNOID__ENCRYPTION__MAIN_KEY=…
KERNOID__HTTP__TRUSTED_PROXIES='["172.16.0.0/12"]'
```

The modules compiled in and their settings are listed under [Modules]({{ '/modules/' | relative_url }}). A table `[modules.<name>]` for a
module that does not exist is an error, and so is a setting a module does not know.

## Certificates of a private CA

Whom kernoid connects to over TLS needs a certificate of an authority the system trusts – in the container image, those of
Debian's `ca-certificates`. For servers of your own with certificates of your own CA – an identity provider, the target
of a webhook, S3, an OpenTelemetry collector, a relay for mail – name its root, in the container as a mounted file:

```toml
[outbound]
ca_roots = "/etc/kernoid/ca.pem"
```

- It counts for the whole process and beside the system's roots, not in their place, for the commands of the command line
  too. (`SSL_CERT_FILE`, which other programs know, *replaces* the system's on Linux.)
- **Not for other domains' mail servers:** a server found through its MX record is checked by DANE or by its MTA-STS policy
  against what everyone trusts, whatever is named here.
- An address in a private network needs `outbound.allow_private_networks` besides.
- PostgreSQL has a setting of its own: `sslmode=verify-full&sslrootcert=/etc/kernoid/ca.pem` in `database.url`.

## Objects in a folder

`[blob] kind = "folder"` keeps the content – mail, files, large originals of the relay – as files below one directory,
sealed with the tenants' keys like objects in S3. It is for an installation whose processes all run on one machine, without
object storage to operate:

```toml
[blob]
kind = "folder"
path = "/var/lib/kernoid/objects"
```

- **One machine.** Several processes and containers of it may share the directory, with the same user. Not several
  machines, and not a network file system: a file must be on the disk when the system says so, and renamed at once or
  not at all.
- **No copies and no presigned URLs:** everything goes through kernoid, and the disk is all there is. Back the directory up
  like a bucket, [after the database]({{ '/operations/' | relative_url }}#backups); files in it never change once they have
  their name.
- Files are written beside their place, brought to the disk and renamed, so a power cut leaves no half an object. The
  directory is made for kernoid's user alone; one that is there keeps its permissions, so check them.
- Under systemd the directory must be writable for the service (`StateDirectory=` or `ReadWritePaths=`), in a container a
  volume.

There is no command to move from a folder into S3 or back.
