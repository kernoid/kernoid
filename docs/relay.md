---
title: A relay by itself
nav_order: 8.75
permalink: /relay/
---

# A relay by itself

A **space** is data that only its members read: it is encrypted on their devices, and a **relay** passes it on without
being able to read it ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)). The program
`kernoid-relay` is such a relay and nothing else: one program, one file. It has no accounts, needs no PostgreSQL and no
object storage, and keeps the spaces of the programs you name.

It is for a small group and one machine. Take [kernoid]({{ '/getting-started/' | relative_url }}) with its service
`relay` instead if accounts are to found the spaces, if vaults are to lie beside kernoid's files, if several
organisations share the relay with a quota for each, or if originals belong in object storage. Devices that reach each
other need [no relay at all]({{ '/peer-sync/' | relative_url }}).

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
  one address.
- **By itself**: set `http.listen = "0.0.0.0:443"` and `http.tls`. The files are read again within a minute of a change.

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
| `http.trusted_proxies` | `[]` | networks whose `Forwarded` and `X-Forwarded-For` headers are believed |
| `database.url` | – | a PostgreSQL database instead of the file; its user owns the tables |
| `database.max_connections` | `10` | connections to PostgreSQL |
| `limits.bytes` | 10 GiB | what all spaces take together |
| `limits.space_bytes` | 2 GiB | what one space takes |
| `limits.spaces` | `1000` | how many spaces there are |
| `limits.requests_per_second` | `50` | requests of one client address, on average; of IPv6 a /64 counts as one |
| `limits.burst` | `1000` | how many of them at once |
| `log.filter` | `info` | targets and levels, e.g. `info,kernoid_relay=debug`; without it `RUST_LOG` |
| `log.format` | `text` | or `json` |

`0` is no limit. What exceeds a limit of storage is refused with `413` and a reason, which the program on the device
gets to see; nothing that is stored goes away. Changes of members and of keys are still taken up to 16 MiB beyond it, so
that somebody can be removed from a full space. Too many requests are answered with `429`; devices keep what they
wanted to send, and send it later.

## Commands

| Command | |
|---|---|
| `kernoid-relay serve` | runs the relay until SIGINT or SIGTERM; requests under way get 30 seconds to finish |
| `kernoid-relay keys add <NAME>` | makes a founding key and prints it, once |
| `kernoid-relay keys list`, `keys revoke <ID>` | the keys; revokes one |
| `kernoid-relay spaces list` | the spaces: identity, scheme, name of the founding key, size, last write |
| `kernoid-relay spaces remove <SPACE>` | removes a space with all it holds; its devices keep what they have |
| `kernoid-relay backup <FILE>` | writes a copy of the relay's file |
| `kernoid-relay check-config` | prints the configuration, without secrets |

They work beside a running relay. `GET /healthz` answers while the program runs, `GET /readyz` while its database
answers.

## Backup

```sh
kernoid-relay --data relay-data backup /backup/relay-$(date +%F).db
```

The copy is complete and consistent, also while devices write. Do not copy `relay.db` by itself while the relay runs:
what was written last is in the files beside it. In PostgreSQL, use `pg_dump`.

To restore, stop the relay, remove `relay.db`, `relay.db-wal` and `relay.db-shm` from its directory, put the copy there as
`relay.db`, and start it.

{: .warning }
> A restored relay does not have what was written after the backup, and devices do not send it again. Devices that had seen
> more than the backup holds may miss what others write next, or be refused. Go back to a backup only when the relay's
> file is lost, and make backups often.

## Limits of this mode

- **One machine.** Several processes on it may use the file, but it must not lie on a network file system. Writes wait for
  each other, for a small group unnoticeably.
- **Everything is in one file,** large originals too. Space freed by removing something is used again, but the file does
  not shrink; a backup is as small as it can be.
- **Who runs the relay** sees the names given to devices and people in a space, who writes when and how much, but no
  contents ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)).
- There is no way to move spaces from here into an installation of kernoid.

On NixOS, the flake's module `nixosModules.kernoid-relay` runs it: `services.kernoid-relay.enable = true`, the
configuration in `services.kernoid-relay.settings`, the commands as `kernoid-relay-admin`.
