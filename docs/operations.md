---
title: Operations
nav_order: 9
permalink: /operations/
---

# Operations

kernoid is one container image and needs two services: PostgreSQL and S3-compatible object storage. Nothing else.

## Processes and roles

Every process runs the same binary; the configuration key `roles` decides what it does:

- `api` – the HTTP server: REST, GraphQL, OpenID Connect, health checks.
- `worker` – background work: projections, cleaning up expired sessions, tokens and failure counts (every 10 minutes),
  delivering back-channel logout notifications, rotating signing keys, ordering certificates (ACME), removing objects
  of deleted mail from object storage and old rows of the mail journal, emptying Trash and Junk after the tenants'
  retention, emptying file trashes after the tenants' retention and indexing
  the text of files for search (every 10 minutes), making DKIM keys for new
  domains and letting new keys sign once DNS shows them, delivering the queue of outgoing mail, and the jobs of modules.

- `smtp` – the MX on port 25 and submission on ports 587 and 465, when `[smtp]` is configured (see
  [Mail]({{ '/mail/' | relative_url }})). Several `smtp` processes can run side by side; each delivers what it
  accepts itself.
- `imap` – IMAP on ports 143 and 993, and POP3 if configured, when `[imap]` is configured and kernoid has
  certificates. `IDLE` hears of changes made by any process through PostgreSQL; run as many as the clients need.
- `ldap` – the directory on ports 389 and 636, when `[ldap]` is configured and kernoid has certificates
  ([Directory]({{ '/directory/' | relative_url }})); it only reads, so run as many as needed.

`all` (the default) runs all of them in one process. For more load, run several `api` processes behind a load balancer and
one or more `worker` processes. **Several workers share the work without doing it twice:**

| Job | How several workers share it |
|---|---|
| projections | each projection's cursor is taken with `FOR UPDATE SKIP LOCKED`: one worker applies a batch, the others skip it and come back; every event is applied once, in order |
| clean-up | deletes of what has expired – running them twice changes nothing |
| back-channel logout | each notification is leased for a minute (`FOR UPDATE SKIP LOCKED`) by the worker that sends it |
| held emails, notifications | a job each, added in the transaction that stores what is to be sent; a schedule looks every minute for what was left behind. A notification is leased for five minutes by the worker that sends it; if that one stops between sending and recording, it is sent again, the mail with the same `Message-ID` |
| clean-up, back-channel logout, signing key rotation, ACME, DKIM keys, link notices, the scan of stored files, housekeeping of each store – mail, calendars, files, the relay, notifications, object storage | jobs of kernoid's queue: each schedule's run becomes one job, however many workers make it; a worker leases it, renews the lease while it runs, and a job whose worker stopped goes to another when the lease ends; a run never starts beside another of its schedule |
| the queue of outgoing mail | each worker leases the due recipients of one domain (`FOR UPDATE SKIP LOCKED`) for ten minutes |
| DKIM keys | one active and one waiting key per domain and algorithm (unique indexes): the first key made stays (`ON CONFLICT DO NOTHING`); a key becomes active in one transaction that retires the one before |

A second worker is for availability more than for load: if one stops, the other carries on.

The queue's jobs and schedules can be seen and handled with `kernoid jobs` ([CLI]({{ '/cli/' | relative_url }})): a job
that failed all its attempts stays `failed` with its last error until it is retried or cancelled. Metrics:
`kernoid_jobs` (by state), `kernoid_jobs_lag_seconds` (the oldest due job's wait),
`kernoid_jobs_attempts_total` and `kernoid_jobs_attempt_seconds` (by kind).

Deployment: Docker Compose – `deploy/compose` to try kernoid out, `deploy/test` for a public test machine behind
Caddy, with mail (its `README.md` walks through the setup) – or Kubernetes with the operator (below). The image is
built for `linux/amd64` and `linux/arm64`. On NixOS, and with devenv, kernoid runs without the image:
[NixOS and devenv]({{ '/nixos/' | relative_url }}).

## Kubernetes

The operator (`kernoid-operator`, in the same image as kernoid) runs kernoid as a resource `Kernoid` describes. It
needs PostgreSQL and S3-compatible object storage from elsewhere, like every installation.

```sh
kubectl apply -f deploy/kubernetes/crd.json -f deploy/kubernetes/operator.yaml
# or, with Helm (from a release on, the chart is published next to the image):
#   helm install kernoid-operator oci://ghcr.io/kernoid/charts/kernoid-operator --version 0.14.0 \
#     -n kernoid-system --create-namespace
kubectl create namespace kernoid
kubectl -n kernoid create secret generic kernoid --from-literal=database-url=… --from-literal=migrate-url=… \
  --from-literal=main-key=$(openssl rand -hex 32) --from-literal=s3-access-key-id=… --from-literal=s3-secret-access-key=…
kubectl apply -f deploy/kubernetes/example.yaml   # after editing it
kubectl -n kernoid get kernoid                      # IMAGE, READY
```

A `Kernoid` names the **image**, kernoid's settings as **environment variables** for every process (`env`, the same
`KERNOID__…` as for a container; secrets with `valueFrom.secretKeyRef`), variables only for the migration
(`migrateEnv`: `KERNOID__DATABASE__MIGRATE_URL`), volumes (e.g. the certificate of the mail protocols), the
**replicas of each role** – `api` and `worker` one each unless set, `smtp`, `imap` and `ldap` none – and, if wanted,
an **ingress** for the web (`hosts`, `className`, `tlsSecret`, `annotations`) and a **bootstrap** (`host`, `domain`,
`administrator`, names, `serviceAccount`). From it the operator makes:

| Object | What |
|---|---|
| Job `<name>-migrate-<hash>` | `kernoid migrate` with the image – once per image; after a failure again when the spec changes |
| Deployment `<name>-<role>` | the role's processes, only that role (`KERNOID__ROLES`), with the migrated image; `api` ready by `/readyz`, the others when they listen |
| Service `<name>-<role>` | the role's ports (not for `worker`); `serviceType: LoadBalancer` for mail from outside, which keeps the client's address (`externalTrafficPolicy: Local`) |
| Ingress `<name>-api` | with `ingress`: each host to the `api` Service, TLS from `tlsSecret`, the annotations for the controller – once the schema is migrated; removed with `ingress` or with the `api` role |
| Secret `<name>-bootstrap`, Job `<name>-bootstrap-<hash>` | with `bootstrap`: `kernoid bootstrap` once the schema is migrated, once |

**The first set-up** (`bootstrap`) makes the first instance, tenant and administrator in an empty installation and
changes nothing where they are. The operator puts new secrets into the Secret first, then the Job hands them to
kernoid: `password-link` is the administrator's one-time link, good for 24 hours, `issuer` where the instance is
reached, and with `serviceAccount` `client-id` and `client-secret` are the credentials of a service account that
administers the instance, good for a year. The Secret stays when the `Kernoid` is removed. The condition `Bootstrapped`
says how it went; if it failed because `serviceAccount` was added later, remove the Secret so that a new one is made.
A link that ran out is replaced with `kernoid account password-link`.

```sh
kubectl -n kernoid get secret kernoid-bootstrap -o jsonpath='{.data.password-link}' | base64 -d
```

Behind an ingress, kernoid must believe the controller's forwarded headers – its addresses in
`KERNOID__HTTP__TRUSTED_PROXIES`, as narrow as the cluster allows: every pod in that network can say who asks and for which
host (a NetworkPolicy that lets only the controller reach the `api` pods closes that) – and the controller must let uploads of any size through (with ingress-nginx
`nginx.ingress.kubernetes.io/proxy-body-size: "0"`).

**Upgrading** is changing `image`: the operator migrates the schema with the new image first – the running
processes keep their image meanwhile – and replaces the processes only once the migration succeeded, one pod at a
time. A failed migration leaves everything as it was; the condition `Migrated` names the Job whose log says why. Correct
the `Kernoid` (its `env`, `migrateEnv`, `volumes`, `image`) and the operator starts another; if the cause was elsewhere –
the database was away, a Secret had a wrong value – delete the Job, and it is made again. The Jobs have the volumes of
the `Kernoid`, too, so that a CA certificate from a volume works there. What keeps the operator from going on is in the
condition `Ready`: `Error` with the API server's answer, or `NameTaken` when an object of that name is there that the
operator did not make – it neither changes nor removes such objects.
Every pod runs as non-root with a read-only root filesystem and no capabilities; the mail and directory roles may
open their ports below 1024 through the namespaced sysctl `net.ipv4.ip_unprivileged_port_start`.

The operator reads `Kernoid` resources and changes only Deployments, Services, Ingresses and Jobs (`operator.yaml`'s
ClusterRole), and creates the Secret of a first set-up; it never reads or changes Secrets. `--namespace` limits it to one namespace.

The **Helm chart** `deploy/helm/kernoid-operator` installs the same: the CustomResourceDefinition and the operator in
the release's namespace. Its values: `image.repository` and `image.tag` (the chart's version unless set),
`watchNamespace` (one namespace – the operator then gets a Role there instead of the ClusterRole), `logFormat`,
`resources`, `nodeSelector`, `tolerations`, `affinity`, `podAnnotations`, `podLabels`, `priorityClassName`,
`imagePullSecrets`. Helm installs a CustomResourceDefinition once and never upgrades it: after upgrading the chart,
apply `deploy/kubernetes/crd.json` of the new release.

Each release pushes the chart as `oci://ghcr.io/kernoid/charts/kernoid-operator` with the release's version (CI's job
`chart`, which also checks that the chart's version is the tag's); between releases it is installed from a checkout
(`deploy/helm/kernoid-operator`).

**OPEN:** a Gateway API route made by the operator, scaling by load.

## TLS and reverse proxies

- **kernoid terminates TLS itself** with `http.tls.certificate` and `http.tls.key` (PEM; TLS 1.2 and 1.3, HTTP/2) –
  or with **certificates from an ACME CA** such as Let's Encrypt (`[http.acme]`, below). The files are read again within a
  minute after they change, and the certificate in use stays if they cannot be read: a renewal needs no restart.
- **Behind a reverse proxy** – Caddy, nginx, Traefik or any other that terminates TLS – kernoid serves plain HTTP.
  List the proxy in `http.trusted_proxies`: only then are its forwarded headers believed. Without it, all clients have the
  proxy's address, and the limit of requests without a login (`limits.anonymous_*`) bounds them together.
- **Which headers the proxy sets** is `http.forwarded_headers`: `x-forwarded` – `X-Forwarded-For`, `X-Forwarded-Host` and
  `X-Forwarded-Proto`, the default – or `forwarded` (RFC 7239). kernoid reads only those. A request's instance is chosen by
  its host and its limits by its address, so a client must never be able to set either: the proxy has to **set** all of
  that family (`X-Forwarded-For` may be appended to), and should remove the other, which it otherwise passes on as the
  client sent it – `header_up -Forwarded` in Caddy's `reverse_proxy`, `proxy_set_header Forwarded "";` in nginx.
  If your proxy sets only `Forwarded`, set `http.forwarded_headers = "forwarded"`
  (`KERNOID__HTTP__FORWARDED_HEADERS=forwarded`). Without it all clients have the proxy's address and share one limit, and where the proxy connects with another host
  than the instance's domain, every request is answered `404`. kernoid warns once in its log when a trusted proxy sends
  only the headers it does not read.
- **What the proxy lets through:** every method – `PUT` for the parts of large files below `/jmap/upload/`, and those of
  WebDAV, CalDAV and CardDAV (`PROPFIND`, `REPORT`, `MOVE` …) – and bodies as large as the files people upload.

**Mail behind a reverse proxy.** SMTP, submission, IMAP and POP3 do not pass through an HTTP proxy: kernoid
terminates TLS for them itself. When the proxy holds the certificates, point `mail.tls.certificate` and `mail.tls.key`
at its files for the mail host; kernoid reads them again within a minute after they change, and keeps the certificate
in use if a file cannot be read. kernoid must be able to read them – `deploy/test` runs Caddy as kernoid's user.

Issuer and links are built from `http.public_scheme` and the instance's primary domain, never from a request.

### Files and the container's user

The image runs as user and group `65532` ("nonroot"), without root's rights to read everything. What is mounted into it
has to be readable for that user, and what kernoid writes into, writable:

```sh
sudo install -d -o 65532 -g 65532 -m 700 tls
sudo install -o 65532 -g 65532 -m 600 fullchain.pem privkey.pem tls/      # and again after each renewal
```

```yaml
    volumes: ["./tls:/tls:ro"]
    environment:
      KERNOID__HTTP__TLS__CERTIFICATE: /tls/fullchain.pem
      KERNOID__HTTP__TLS__KEY: /tls/privkey.pem
```

Mount the folder, not the single files: a file that is replaced stays the old one in a container that has it mounted. If
kernoid does not start and names a file with `Permission denied`, this is why. With Compose's `read_only: true` nothing
but `/tmp` and what is mounted can be written, and `/tmp` is gone with the container.

### Certificates from an ACME CA

```toml
[http.acme]
contact = ["mailto:ops@example.org"]
terms_agreed = true          # you have read the CA's terms of service; kernoid does not agree for you
# directory = "https://acme-v02.api.letsencrypt.org/directory"
# http_listen = "0.0.0.0:80"
# renew_days = 30
```

- The **worker** orders a certificate for every domain of every instance that has none, or whose certificate ends
  within `renew_days`, using the **HTTP-01** challenge – at most ten per round, once an hour. A failed order waits an
  hour before the next attempt, doubling up to a day, so that the CA's rate limits are not used up. Names for local
  use (`localhost`, `.test`, `.local`, `.internal`, `.example`, `.invalid`, `.home.arpa`) are left out.
- **Every `api` process** serves the certificates by SNI (falling back to `http.tls`, if set) and answers the CA's
  requests at `http://<domain>/.well-known/acme-challenge/…` on `http_listen`; everything else there is redirected to
  HTTPS – for the instances' domains only. Port 80 from outside must reach `http_listen` of an `api` process.
- **Everything lives in PostgreSQL** – the account key and the certificates' keys sealed with the main key – so any
  `api` process answers any challenge and serves any certificate; they pick up new ones within a minute.
- `kernoid acme status` lists every instance domain with the end of its certificate, or why ordering one failed.
- The **account** at the CA is made at the first order (ECDSA P-256, requests signed with ES256) and kept for the
  directory; before each round kernoid asks the CA for it again (`onlyReturnExisting`). When the CA refuses an order,
  `kernoid acme status` shows its error document, e.g. `rateLimited: … (again after 3600 s)`.
- **A renewal keeps the certificate's key** (P-256, made with the domain's first certificate), so that what is published
  about it stays true – above all [TLSA records]({{ '/mail/' | relative_url }}#dane-for-incoming-mail). Up to 0.13.2 every
  renewal made a new one.
- **A new key takes two steps**, so that it can be published before it is used:

  ```sh
  kernoid acme next-key mail.example.org       # makes the next key and shows the TLSA records of both; run again, it shows them again
  # publish both, wait twice the records' TTL
  kernoid acme use-next-key mail.example.org   # the worker orders a certificate with it within the hour
  kernoid acme status                          # no next key any more: it is in use – now the old record can go
  ```

  `use-next-key` looks at DNS first: where TLSA records are published and none names the next key, it refuses. `--force`
  does not look – for a key that has become known to others, or one the CA refuses (`badPublicKey`, after a certificate was
  revoked for it). Without TLSA records there is nothing to wait for.
- Testing: point `directory` at a test CA such as [Pebble](https://github.com/letsencrypt/pebble), with its root in
  `ca_root`. Let's Encrypt's staging directory (`https://acme-staging-v02.api.letsencrypt.org/directory`) has higher
  limits than production. The ignored test `orders_from_a_test_ca` (`crates/kernoid-server/tests/acme.rs`) orders
  from Pebble:

  ```sh
  docker network create pebble
  docker run -d --name challtestsrv --network pebble ghcr.io/letsencrypt/pebble-challtestsrv:2.8.0 \
    -defaultIPv4 192.168.65.254 -defaultIPv6 ""          # the address under which containers reach this host
  docker run -d --name pebble --network pebble -p 14000:14000 -e PEBBLE_VA_NOSLEEP=1 \
    ghcr.io/letsencrypt/pebble:2.8.0 -config test/config/pebble-config.json -dnsserver challtestsrv:8053
  docker cp pebble:/test/certs/pebble.minica.pem /tmp/pebble.minica.pem
  KERNOID_TEST_ACME_DIRECTORY=https://localhost:14000/dir KERNOID_TEST_ACME_ROOT=/tmp/pebble.minica.pem \
    KERNOID_TEST_ACME_HTTP=0.0.0.0:5002 cargo test -p kernoid-server --test acme -- --ignored
  ```

## Database and migrations

kernoid uses two PostgreSQL roles:

- the **owner** of the schema runs `kernoid migrate` (`database.migrate_url`);
- the **runtime role** serves (`database.url`) with only what `kernoid migrate` grants it – it can add events but
  never change or remove them.

Migrations do not run when kernoid starts: run `kernoid migrate` before starting a new version. It needs the object
storage as well, where it reads who was erased since a backup, and waits up to two minutes for it. Connections carry a
statement timeout and an idle-in-transaction timeout (see [Configuration]({{ '/configuration/' | relative_url }})).

Give kernoid a PostgreSQL server of its own if you can. What follows from events – webhooks above all – waits until no
older transaction is open anywhere on the same server, in other databases too: a program beside kernoid that keeps a
transaction open for hours delays them that long. Nothing is lost, and logins, mail and files do not wait.

**Commands of the owner.** `kernoid migrate`, `kernoid keys rewrap` and `kernoid privacy bring-back` need
`database.migrate_url`, which the serving processes do not have. Run them where it is:

| | |
|---|---|
| Compose | `docker compose run --rm migrate keys rewrap` |
| NixOS | `kernoid-owner keys rewrap` |
| Kubernetes | a Job like the operator's migration, with other arguments: `kubectl -n kernoid get job <name>-migrate-<hash> -o yaml` (it is kept for a day), then change `metadata.name` and `args` to `["keys", "rewrap"]`, remove `ownerReferences`, `selector`, the labels and `status`, and `kubectl create -f` it |

### Upgrading

Read the release's section in the [changelog](https://github.com/kernoid/kernoid/blob/main/CHANGELOG.md) first –
it says what to do besides migrating. Then:

1. Back up the database and the object storage (below).
2. Run `kernoid migrate` with the new version – Compose's `migrate` service does it before `kernoid` starts; the
   operator runs it as a Job.
3. Start the new version.

While the migration runs, processes of the old version keep running against the new schema; a release whose
migrations the old version cannot work with says so in the changelog, and then the old processes stop first. So it is from
0.11 to 0.12 – with Compose, leave out the last line of the backup's commands, which starts the old version again, change the
version and then run `docker compose up -d`; the operator replaces them pod by pod, so deactivate no account until all pods are new.
From 0.12 to 0.13 it is so where people log in with SAML at an identity provider: until the old processes are replaced, these
logins fail. Before 1.0 upgrades are not checked with every release.

**Back to the version before.** Migrations go forward only, and `kernoid migrate` of an older version refuses a schema it
does not know. Its processes may start with the new schema all the same, but cannot change what the new version has written
something new about: with 0.11, every change of an account whose app logins 0.12 ended fails with `503`. So the way back is to
restore the backup of step 1 and start the old version. What came in after that backup – mail above all – is
lost with it, so look at the new version first: `GET /readyz`, a login, a message in and out. If you upgrade at a
quiet hour and hold port 25 closed until then, other servers keep their mail and send it again.

### After updating from 0.11: end the logins of apps

Up to 0.11 a program on a person's device could get a login of an app without the person noticing it. The version after it
asks them to confirm each one ([Login]({{ '/login/' | relative_url }}#logins-of-programs-on-a-device)), but logins made before
go on until they are ended. So after this update, or a later one that skipped it, this step is **required**:

1. Stop **all** processes of the old version – `api` above all, on every machine. As long as one runs, such logins can
   still be made.
2. For every instance (`kernoid instance list`), run

   ```sh
   kernoid app end-logins <INSTANCE> --on-device
   ```

   It ends the logins of kernoid's own apps and of every registered application that is answered on the device: with a
   redirect URI of a private scheme, `localhost` or a loopback address, now or when a login that is still kept was made. It
   shows how many and asks first – a script says `--yes` –; `--dry-run` only counts. People log in to these apps again. If it is interrupted, run
   it again.
3. If accounts were deactivated to lock somebody out and activated again later, end their logins, too: before this update
   they came back with the account. `kernoid account end-app-login <ACCOUNT> all`. App passwords still come back with it: to
   lock somebody out, set a new password or remove them (`kernoid account app-password remove`).

Refresh tokens and kernoid's own access tokens are refused at once. An access token in the **JWT format** (an
application's option) stays good for up to an hour with programs that check only its signature; keep such a program from
answering for that hour if it matters.

**What to look at, if you suspect that somebody had such a login.** With it they could read, change, delete and send whatever the
scopes reached – with kernoid's own apps all mail, calendars, contacts, tasks and files of the account – and leave behind what does not
end with the login:

| What | Where to look |
|---|---|
| others' access to mail, calendars, address books and files | `kernoid mail access`, `kernoid collections access`, `kernoid files access <ACCOUNT>`; in the audit log the events `account.mail_access_set` and those of the other shares |
| public links to files | the event `account.file_link_added` in the audit log; in the web app, Link at the file or folder |
| the vacation response, which can answer everyone who writes | the account page |
| the address new mail comes from, and the names given to mailboxes | the mail settings on the account page |
| encryption of mail on arrival, switched on or off | Encryption on the account page; the event `account.mail_e2e_set` |
| an OpenPGP key that others encrypt to | Encryption on the account page; the events `account.openpgp_key_added` and `…_retired`; [below](#an-openpgp-key-that-is-not-the-persons) |
| which notifications go where | the notification settings |
| mail sent, drafts, invitations and events in the calendar | the mailboxes and calendars |
| members of an encrypted vault: see below | whom the vault is shared with, in the web app; `kernoid files access <ACCOUNT>` |
| encrypted spaces of its own, and vaults on them | `kernoid relay spaces <TENANT>`: the spaces with the account that founded each, and when it was last written to |
| entries in encrypted calendars and address books, made up, replaced or removed | the calendar or address book; entries are not signed |
| keys that no longer open: protected copies of the OpenPGP key replaced, wrapped keys of vaults and encrypted calendars and address books replaced or removed | whether they still open on a device that has no copy yet; the events `account.openpgp_key_*` for the OpenPGP key – changes of wrapped keys are not in the audit log |

Such a login could **not** make app passwords, set filters or forwarding (Sieve), or change the password, second factors, passkeys,
linked providers, consents or anything in the administration: these need a session. A look at the app passwords (`kernoid account
app-password list <ACCOUNT>`) and filters (`kernoid mail sieve list <ACCOUNT>`) is worth it all the same if somebody may
have had the person's browser or password. Subscriptions to push messages end with the login they were made with.

**Encrypted vaults and spaces.** The login alone opens none of them and adds no device or member to one: the relay takes a
change of who is in a space only signed by a device that is in it, and what the server keeps for the account – recovery codes
of vaults, protected copies of the OpenPGP key – is encrypted. But it could prepare that others' apps let somebody in, and what comes
of it **outlives the login**, because a device that is in a vault has keys of its own:

- It could share a vault's folder with another account. The next time a device that may add members opens the vault, its app
  makes that account a member. The same goes for encrypted calendars and address books once their sharing is saved again in the app.
- It could put an OpenPGP key of its own in place of the account's; an **app password** could do the same. A vault, calendar
  or address book that others share with the account after that has its key encrypted to the wrong one. Whoever holds the
  secret of that one can open it, but only together with a login that gets at the wrapped key: a valid one of an account
  that has access (`VaultKey/get`, `CollectionKey/get`). So ending the logins ends this way in, too – until there is another
  login. Now replacing a key takes more than an app's login ([below](#an-openpgp-key-that-is-not-the-persons)).
- It could found spaces and show one as a vault of the account. What the person puts there, whoever founded it can read.
- It could remove a vault: its space is removed from the relay with everything in it.

So look first at the OpenPGP key and at whom vaults are shared with, before anybody opens a vault. If a foreign key or
member was there, take the member out of the vault, which changes its keys for what is written from then on; what was in it has been
readable.

**OPEN:** the apps show the members of a vault, not the devices each came in with; and there is no command that compares the wrapped
keys with the OpenPGP keys they should be for. The copies of encrypted codes and keys such a login could read are worth something only to
who gets a passkey or recovery code of the person as well; a way to make all of them anew at once is missing.

### An OpenPGP key that is not the person's

Once an account had an OpenPGP key, only the person logged in with the browser replaces or retires it: with a login of the last 15
minutes, and with the second factor if the account has one. What opens the key – its protected copies – is changed only in
a session of the browser, too. Apps and app passwords get `forbidden`. The same goes for switching encryption of mail on arrival on or off.

**What an app can still do:** make the **first** key of an account that never had one. Others then encrypt to a key whose
secret the person may not have. The app cannot switch encryption of incoming mail on with it, but the person can, on the account page, and
would not be able to read what comes in from then on. So a key on the account page of somebody who made none is a sign: they
replace it, as below, before they switch anything on. There is no earlier key to open then.

A key that was replaced before the update stays replaced. The person notices when their recovery code or passkey does not
unlock the key; the web app says so if the code or passkey opens an earlier key. The audit log has the event
`account.openpgp_key_added` with the fingerprint and, for keys made since the update, under `login` what whoever made it was logged in
with: `session`, `app` with its application, `app_password` with its id, or `password`. `account.mail_e2e_set` says the same of
encryption of mail switched on or off; before the update an app's login could do that, too.

The way back, by the person:

1. End the logins and set a new password first (above), or the key can be read or replaced again.
2. Log in and at once, on the account page under *End-to-end encryption*, enter the **old recovery code** or
   use a passkey of the earlier key. It opens the earlier key on that page.
3. In the same place, without closing the page, *Replace my key*. If the login has grown older than 15 minutes, the app sends the
   person to log in again; then the old code is entered once more. The app shows a new recovery code first and changes nothing
   before the person says that they have kept it. From then on the new code opens the new key and the earlier ones that were open. Keep the
   old code as well, also after an error; then load the page again to see which key is in use. An earlier key that was not open keeps its old code. If the app says that the new code does not open an
   earlier key yet, *Try again*. Then add the passkeys again: each opens the new key and the earlier ones
   open at that moment.
4. Let those who shared an encrypted vault, calendar or address book since the replacement take the account out and share it again:
   what they gave was encrypted to the foreign key.

What can be read afterwards:

- **What was encrypted to the earlier key: yes.** kernoid never destroys a retired key; it is no longer used to encrypt, but it opens what was
  encrypted to it, with its recovery code or a passkey for it. Without either of them it stays closed. If the tenant recovers keys,
  its administrators can recover only the key in use, not an earlier one
  ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md), 8.2).
- **What was encrypted to the foreign key: no.** That is mail others encrypted to it and, if the account encrypts its mail
  as it arrives, all mail that came in meanwhile. Only whoever made that key can open it; ask the senders to send it again.

**OPEN:** a retired key cannot be taken into use again; the person makes a new one.

## Health, metrics, logs

| | |
|---|---|
| `GET /healthz` | the process runs – nothing about its dependencies, so an orchestrator does not restart every process when the database is away |
| `GET /readyz` | PostgreSQL and object storage answer; `503` otherwise |
| `/metrics` | Prometheus metrics on `http.metrics_listen` – keep that address internal: `kernoid_http_requests_total` (counter) and `kernoid_http_request_duration_seconds` (histogram with Prometheus's default buckets, 5 ms to 10 s), by `method`, `route` (the pattern, not the path) and `status`; `kernoid_limits_total` by `meter` and `result` (`allowed`, `refused`, `failed`) and `kernoid_limit_blocks_total` by `meter` |
| logs | text or JSON on stdout (`log.format`); traces to OpenTelemetry with `log.otlp_endpoint`. A part of a path that lets in whoever knows it – the token of a public link – is logged as `{token}`, queries not at all. `ERROR` is what kernoid did wrong; an answer of `502` to `504` is a warning, `507` (a full quota) nothing special |

**Traces** go to the collector over OTLP/HTTP with binary protobuf, in batches (at most 512 spans, at least every five
seconds); `log.otlp_endpoint` is the full URL of the traces, `…/v1/traces`. The resource is `service.name = kernoid`
plus whatever `OTEL_RESOURCE_ATTRIBUTES` names (`key=value,…`). A span carries its fields as attributes and the
events logged in it as span events; an `ERROR` event marks it failed. Trace ids start with each request – kernoid
neither reads nor sends `traceparent`. When the collector is away, spans are dropped (at most 2048 wait), and
kernoid says so once on stderr; at exit it waits up to five seconds for the last batch.

## Keys

**The main key** (`encryption.main_key`) wraps the tenant keys and seals everything else kernoid must read again: signing
and SAML keys, the keys for DKIM, TLS, Web Push and digital credentials, the account at the certificate authority, the
secrets of webhooks, identity providers and authenticator apps, notifications to somebody without a tenant, and
privacy's secrets with the list of erased subjects in object storage. To change it:

1. Set the new key as `main_key`, move the old one to `previous_main_keys` – with Compose `KERNOID_PREVIOUS_MAIN_KEYS` in
   `.env`, as `["<old key>"]` –, and restart **every** kernoid process: from here on, all of them open what either key sealed
   and seal with the new one.
2. Run `kernoid keys rewrap` as the owner of the schema: it needs `database.migrate_url`, and without it ends saying so. It
   seals everything again with the new key and shows what it found. It can run again at any time; it ends with
   an error if there is something no configured key opens, and leaves that as it is.
3. Once `kernoid keys status` shows nothing under `previous` or `unknown`, remove `previous_main_keys` and restart. Keep the
   old key with the backups that were made with it.

Requests with an `Idempotency-Key` are remembered for a day by a hash that needs the key they came under: remove the old
key a day after step 1 at the earliest, or repeating one of them is refused as another request with its key.

**Tenant keys** encrypt a tenant's content in object storage. `kernoid keys rotate <tenant>` adds the next key: new
content is encrypted with it, older content stays readable.

**Signing keys** sign ID tokens, one set per instance – through the API (`/v1/instance/signing-keys`) or the CLI:

1. `kernoid signing-key add <instance>` – the new key is published in the JWKS at once but does not sign yet;
2. wait until clients have fetched the JWKS again, then `kernoid signing-key activate <instance> <kid>`;
3. the former key stays published, inactive; remove it once its ID tokens have expired (an hour).

**kernoid's SAML key** of an instance changes the same way, by hand: `kernoid saml-key add`, then – once the SAML
providers have the new metadata – `kernoid saml-key activate` (see [Federation]({{ '/federation/' | relative_url }})).

The worker also rotates signing keys on its own (`[oidc]` in the [configuration]({{ '/configuration/' | relative_url }})): a
key that has signed for `key_rotation_days` (90) gets a successor, published for `key_publish_hours` (24) before it
signs; a key that no longer signs is removed after `retired_key_days` (30). Its changes appear in the audit log as
`system:key-rotation`.

## Backups

A backup has three parts. Without any one of them, nothing can be restored.

| Part | What it holds | How |
|---|---|---|
| **PostgreSQL** | the events (all identity and administration, the audit log), the read models, sealed secrets and keys, sessions | continuous archiving with point-in-time recovery (e.g. `pg_basebackup` with WAL archiving, or the provider's backups); `pg_dump` for small installations |
| **Object storage** – or its folder (`[blob] kind = "folder"`) | the content: mail, files – encrypted with the tenants' keys | bucket versioning or replication to a second site, or a copy (`rclone`, the provider's backups) |
| **The main key** | `encryption.main_key` – without it, the tenant keys, signing keys and every sealed secret cannot be opened | kept apart from both, e.g. in the operator's password manager or a key store; never next to a database backup |

On NixOS the module makes all three, and brings them back ([Backup and the way back]({{ '/nixos/' | relative_url
}}#backup-and-the-way-back)).

**Order and consistency.** kernoid writes content to object storage before the database records it. So:

1. take the database backup first,
2. then the object storage backup (or snapshot) – it then contains everything the database refers to, except what was
   deleted in between: the worker removes objects a while after nothing refers to them any more, and the database backup
   may still refer to them. Stop the worker from before step 1 until step 2 is done, or have versions in the bucket that
   are kept longer than a backup takes.

Objects in storage that the database does not know (written after its backup) are harmless. A database newer than
the object storage would refer to content that is missing – avoid it by the order above, or with bucket versioning
(restore the bucket to the database backup's time or later).

With Compose, where one process does everything, kernoid stops for the time the copy takes:

```sh
docker compose stop kernoid
docker compose exec -T postgres pg_dump -U postgres -Fc kernoid > kernoid.dump
docker compose stop s3
docker run --rm -v kernoid_garage-meta:/meta:ro -v kernoid_garage-data:/data:ro -v "$PWD":/backup \
  docker.io/library/alpine:3.24.3 tar -czf /backup/garage.tar.gz /meta /data
docker compose up -d
```

and `.env`, which has the main key, goes to another place than these two files.

**Restoring:**

1. Restore PostgreSQL (as the owner), then run `kernoid migrate`, always and before anything serves: it brings a restored
   older schema up to date, and after a `pg_dump` it lets webhooks go on where they stood – a new PostgreSQL cluster counts
   its transactions from the start, and without this step no new event would be sent. Until it ran, the worker logs
   `the database was restored into another PostgreSQL cluster`.
2. Restore the object storage bucket.
3. Configure the main key (and `previous_main_keys`, if the backup is older than the last change of main key).
4. Check before serving: `kernoid keys status` must show nothing under `unknown`; `kernoid check-config`
   shows the configuration.
5. Start the processes; `GET /readyz` answers `200` once PostgreSQL and object storage are reachable.

**Who was erased since the backup is erased again**, and deleted tenants are deleted again: a sealed list in object storage
(`tenants/<instance>/privacy/erased-subjects.json`) tells `kernoid migrate` and the worker ([Privacy]({{ '/privacy/' |
relative_url }})). When an older copy of the object storage is restored, too – or of the database, with
`[blob] kind = "database"` – that list would be the old one. So keep the current one: `kernoid privacy erased-list` prints it
before the restore, `kernoid privacy put-back-erased-list` reads it from standard input after the restore and before
`kernoid migrate`, as the owner. It names nobody.

**To have a person or a tenant back** that was erased or deleted by mistake: restore the backup, and before
`kernoid migrate`, with no kernoid running on that database, `kernoid privacy bring-back <account or tenant>`. It takes them off the list
– a tenant with its people – and leaves everybody else on it. It is in the tenant's audit log.

### Restoring with Compose

From the two files of the [backup](#backups) and the `.env` it was made with, in `deploy/compose`. **This replaces what is
there now**, the database and the object storage.

```sh
# Who was erased until now – leave this and the line below that reads it out if this server is gone, or new.
docker compose exec -T kernoid kernoid privacy erased-list > erased.json

docker compose down
docker run --rm -v kernoid_garage-meta:/meta -v kernoid_garage-data:/data -v "$PWD":/backup:ro \
  docker.io/library/alpine:3.24.3 sh -c 'find /meta /data -mindepth 1 -delete && tar -xzf /backup/garage.tar.gz -C /'
docker compose up -d --wait postgres s3
docker compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 \
  -c 'DROP DATABASE IF EXISTS kernoid WITH (FORCE)' -c 'CREATE DATABASE kernoid OWNER kernoid_owner' \
  -c 'REVOKE ALL ON DATABASE kernoid FROM PUBLIC' -c 'GRANT CONNECT ON DATABASE kernoid TO kernoid_app'
docker compose exec -T postgres pg_restore -U postgres -d kernoid --exit-on-error < kernoid.dump

docker compose run --rm -T migrate privacy put-back-erased-list < erased.json
docker compose run --rm migrate keys status     # nothing may be under `unknown`
docker compose up -d                            # migrates, then starts kernoid
```

On a new server, `docker compose up -d --wait postgres s3` comes first, once, and then `docker compose down`: it makes the
volumes and the roles, with the passwords of `.env`.

Sessions, codes and tokens in the backup are restored with it – end them if the backup may have fallen into other
hands: `kernoid signing-key add` and `activate` for each instance (old ID tokens stop verifying once the old key is
removed), and new client secrets for confidential applications.

**Test the restore**, not only the backup: restore into a separate installation now and then and log in there.

## When nobody can administer an instance

Administration needs an account with an instance or tenant role. If none of them can log in any more – passwords
forgotten, second factors lost, accounts deactivated – the **operator's command line** is the way back. It talks to
the database directly, needs no login, and its changes are events naming `operator` in the audit log.

1. Find the account: `kernoid instance list`, `kernoid tenant list <instance>`, `kernoid account list <tenant>`.
2. Let it in again:
   - `kernoid account reactivate <account>` if it was deactivated;
   - `kernoid account password-link <account>` prints a link with which the person sets a new password, once, within
     24 hours; `kernoid account password <account>` sets one read from standard input, never from the command line;
   - `kernoid account reset-second-factors <account>` if its devices are lost; it sets up new ones at the next login
     when the tenant requires a second factor.
3. Give it the role, if it lost it: `kernoid instance grant <instance> --account <account> --role instance_admin`, or
   `kernoid tenant grant <tenant> --account <account> --role tenant_admin`.
4. Log in and look at the audit log for how it came to this.

kernoid refuses changes that would leave nobody active in charge (see [Administration]({{ '/administration/' | relative_url }})),
so this is for accidents outside kernoid's reach – lost devices, people leaving. Whoever can run the CLI can do all
of this: keep access to the database and to the main key as narrow as access to the servers.
