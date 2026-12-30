---
title: A relay by itself
nav_order: 8.75
permalink: /relay/
---

# A relay by itself

A **space** is data that only its members read: it is encrypted on their devices, and a **relay** passes it on without
being able to read it ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)). The program
`kernoid-relay` is such a relay and nothing else: one program, one file. It has no accounts, needs no PostgreSQL and no
object storage – though it can keep large originals in a folder or in S3 –, and keeps the spaces of the programs you
name.

It is for a small group and one machine. Take [kernoid]({{ '/getting-started/' | relative_url }}) with its service
`relay` instead if accounts are to found the spaces, if vaults are to lie beside kernoid's files, or if several
organisations share the relay with a quota for each. Devices that reach each other need
[no relay at all]({{ '/peer-sync/' | relative_url }}).

## Start

**With Cargo.** You need Rust 1.94 or later and a C compiler:

```sh
cargo install kernoid-relay --locked --no-default-features --features program
kernoid-relay --data relay-data --domain example serve
```

**With Docker**, from `deploy/compose/`:

```sh
docker compose -f relay-alone.yaml up -d
docker compose -f relay-alone.yaml exec relay kernoid-relay keys add "Ada's team"
```

**With kernoid's own program**, which has the same commands and options as `kernoid relay-alone`. They read neither
kernoid's configuration nor its database, and `relay-alone` must be the first argument:

```sh
kernoid relay-alone --data relay-data --domain example serve
```

The same from kernoid's image, with the file in a new volume. A container has to listen on all its addresses to be
reached; `-p` decides who reaches it:

```sh
docker run -d --name relay -v relay-data:/data -p 127.0.0.1:8480:8480 -e KERNOID_RELAY__HTTP__LISTEN=0.0.0.0:8480 \
    ghcr.io/kernoid/kernoid:0.13.0 relay-alone --data /data --domain example serve
docker exec relay kernoid relay-alone --data /data keys add "Ada's team"
```

Any other directory you mount there must belong to the user 65532, whom the container runs as.

(`kernoid relay` is something else: the spaces of an installation's tenants.)

`example` stands for the **scheme** of the program whose spaces the relay keeps; its documentation names it. Without
`--domain` or `domains` it is `kernoid` alone. A program reaches the relay at `http://127.0.0.1:8480/relay/example`.

Then make a founding key, also while the relay runs, and give it to whoever is to found spaces:

```sh
kernoid-relay --data relay-data keys add "Ada's team"
```

## Who founds spaces

`founding` has three values:

| | |
|---|---|
| `key` | whoever holds a founding key. The default |
| `anyone` | whoever reaches the relay. It warns of this in its log when it starts |
| `nobody` | no new spaces; those that are there go on |

A key founds as many spaces as the limits allow. To join a space nobody needs one: its members invite others. The relay
keeps only a hash of a key, so a lost one cannot be shown again – revoke it and make another. Revoking stops founding;
the spaces founded with the key go on.

A program passes the key where it would pass an account's token: `Streams::found(url, Some(key), …)` or
`Streams::publish(space, url, Some(key))` in `kernoid-spaces`, the header `kernoid-session` in the protocol.

## Beyond this machine

By default the relay listens on this machine only. For others to reach it, it needs HTTPS: contents are encrypted either
way, but tokens and founding keys are not.

- **Behind a reverse proxy** (Caddy, nginx, Traefik) that has the certificate: leave `http.listen` as it is, let the proxy
  pass `/relay/` on, allow bodies of 64 MiB, and name the proxy in `http.trusted_proxies`. Otherwise all clients count as
  one address. A proxy that sets `Forwarded` instead of `X-Forwarded-For` needs `http.forwarded_headers = "forwarded"`.
- **By itself**: set `http.listen = "0.0.0.0:443"` and `http.tls`. The files are read again within a minute of a change.
  A key on an elliptic curve must name its curve, see below.

To try HTTPS with a certificate of your own (the devices must trust it), name the curve in the key – the OpenSSL that
comes with macOS otherwise writes its parameters out, and such a certificate is refused:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve \
  -nodes -days 365 -subj /CN=relay.example -addext subjectAltName=DNS:relay.example -keyout relay.key -out relay.pem
```

## Configuration

A TOML file named by `--config` or `KERNOID_RELAY_CONFIG`; environment variables override it, with two underscores between
levels: `KERNOID_RELAY__HTTP__LISTEN=0.0.0.0:8480`. Every key has a default. `kernoid-relay check-config` prints what holds.

```toml
data = "/var/lib/kernoid-relay"
domains = ["example"]

[http]
trusted_proxies = ["127.0.0.1/32"]

[limits]
bytes = 53687091200   # 50 GiB
```

| Key | Default | |
|---|---|---|
| `data` | `relay-data` | the directory of the relay's file, `relay.db`; `--data` overrides it. Made readable by this user alone |
| `domains` | `["kernoid"]` | the programs whose spaces are kept, by their schemes (`a-z`, `0-9`, `-`); `--domain`, once for each, overrides it |
| `founding` | `key` | who founds spaces: `key`, `anyone`, `nobody` |
| `http.listen` | `127.0.0.1:8480` | the address and port |
| `http.tls.certificate`, `http.tls.key` | – | HTTPS with these PEM files |
| `http.trusted_proxies` | `[]` | networks of reverse proxies whose forwarded headers are believed |
| `http.forwarded_headers` | `x-forwarded` | which headers they set: `x-forwarded` (`X-Forwarded-For`) or `forwarded` (RFC 7239); the others are not read |
| `database.url` | – | a PostgreSQL database instead of the file; its user owns the tables |
| `database.max_connections` | `10` | connections to PostgreSQL |
| `blob.kind` | – | where originals larger than 64 KiB go instead of the database: `folder` or `s3`, see [below](#large-originals-elsewhere) |
| `blob.path` | required for `folder` | the directory; made if it is not there, readable by this user alone |
| `blob.endpoint`, `blob.region`, `blob.bucket`, `blob.access_key_id`, `blob.secret_access_key`, `blob.allow_http` | – | for `s3`, as in [kernoid's configuration]({{ '/configuration/' | relative_url }}) |
| `limits.bytes` | 10 GiB | what all spaces take together |
| `limits.space_bytes` | 2 GiB | what one space takes |
| `limits.spaces` | `1000` | how many spaces there are |
| `limits.requests_per_second` | `50` | requests of one client address, on average; of IPv6 a /64 counts as one |
| `limits.burst` | `1000` | how many of them at once |
| `limits.connections` | `500` | connections open at once; one more is closed at once |
| `limits.connections_per_address` | `100` | of one client address; those of `http.trusted_proxies` count towards `limits.connections` alone |
| `log.filter` | `info` | targets and levels, e.g. `info,kernoid_relay=debug`; without it `RUST_LOG` |
| `log.format` | `text` | or `json` |

`0` is no limit. What exceeds a limit of storage is refused with `413`, the code `full` and a reason,
which the program on the device gets to see; nothing that is stored goes away. Changes of members and of keys are still
taken up to 16 MiB beyond it, so that somebody can be removed from a full space. Too many requests are answered with `429`; devices keep what they
wanted to send, and send it later. A connection is closed when nothing is asked on
it for 30 seconds – over HTTP/2, when it asks nothing in the first 30 seconds, or stops answering. The system must let
the program open more files than `limits.connections`; many allow 1024, and macOS 256 (`ulimit -n`).

**Memory.** The relay reads a request whole before it can check who signed it. What all of them may take together is fixed:
512 MiB for originals (up to 64 MiB each) and 64 MiB for everything else (up to 5 MiB each), so 576 MiB at the most, of
which one address gets a quarter. A request counts with the size it announces, from its first byte to its answer. Others wait
up to 30 seconds and are then answered with `503`; devices try again later. While a body is put together, the
program needs about twice its size: with 512 MiB of uploads at once it was measured at 1.1 GiB. That is the worst case, not
what it takes by itself. On a machine with less, let the proxy in front limit how many large uploads run at once.

## Large originals elsewhere

Documents, pictures and recordings make up most of what a relay keeps. With `blob` those larger than 64 KiB are files in a
folder, or objects in S3, and the database stays small:

```toml
data = "/var/lib/kernoid-relay"

[blob]
kind = "folder"
path = "/var/lib/kernoid-relay/originals"
```

- What is in the database already stays there and is served from there; only new originals go to the new place.
- Leave `blob` as it is from then on. Without it, the relay cannot serve what is there, and says so in its log.
- The files are sealed like everything a relay keeps: only the devices of a space can open them.
- What belonged to a stream or space that was removed goes within about five minutes; the space is freed at once.
- A folder is for one machine, not for a network file system.

## Commands

| Command | |
|---|---|
| `kernoid-relay serve` | runs the relay until SIGINT or SIGTERM; requests under way get 30 seconds to finish |
| `kernoid-relay keys add <NAME>` | makes a founding key and prints it, once |
| `kernoid-relay keys list`, `keys revoke <ID>` | the keys; revokes one |
| `kernoid-relay spaces list` | the spaces: identity, scheme, name of the founding key, size, last write |
| `kernoid-relay spaces remove <SPACE>` | removes a space with all it holds, for good; its devices keep what they have, and are told (`SyncError::SpaceRemoved` in `kernoid-spaces`) |
| `kernoid-relay backup <FILE>` | writes a copy of the relay's file |
| `kernoid-relay check-config` | prints the configuration, without secrets |
| `kernoid-relay licenses` | prints the licences of what others made and is in the program |

They work beside a running relay. `serve` and `keys add` make a relay where none is, and say so; the others refuse and name
the file they looked for. `GET /healthz` answers while the program runs, `GET /readyz` while its database
answers.

## Backup

```sh
kernoid-relay --data relay-data backup /backup/relay-$(date +%F).db
```

The copy is complete and consistent, also while devices write. Do not copy `relay.db` by itself while the relay runs:
what was written last is in the files beside it. In PostgreSQL, use `pg_dump`.

With `blob`, the copy lacks the originals that are there. Copy the folder or the bucket as well, right after the
database; files in it never change once they have their name.

To restore, stop the relay, remove `relay.db`, `relay.db-wal` and `relay.db-shm` from its directory, put the copy there as
`relay.db`, and start it.

{: .warning }
> A restored relay does not have what was written after the backup, and devices do not send it again. Devices that had seen
> more than the backup holds tell their program that the relay no longer has everything they know (`SyncError::RelayBehind` in
> `kernoid-spaces`), and may miss what others write next. If members were added or removed since the backup, they stop
> synchronising; a device added since is told that it was removed. The devices keep what they have: found a new
> space from one that has everything. Go back to a backup only when the relay's
> file is lost, and make backups often.

## Limits of this mode

- **One machine.** Several processes on it may use the file, but it must not lie on a network file system. Writes wait for
  each other, for a small group unnoticeably.
- **Everything is in one file,** large originals too, unless `blob` names a place for them. Space freed by removing
  something is used again, but the file does not shrink; a backup is as small as it can be.
- **Who runs the relay** sees the names given to devices and people in a space, who writes when and how much, but no
  contents ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)).
- There is no way to move spaces from here into an installation of kernoid.

On NixOS, the flake's module `nixosModules.kernoid-relay` runs it: `services.kernoid-relay.enable = true`, the
configuration in `services.kernoid-relay.settings`, the commands as `kernoid-relay-admin`.
