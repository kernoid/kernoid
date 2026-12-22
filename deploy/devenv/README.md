<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid with devenv

[devenv](https://devenv.sh) 2.4 or later. One `devenv.nix` holds two things:

- **`devenv up`** – kernoid, PostgreSQL 18 and Garage on this machine, plain HTTP on `localhost:8080`: to try kernoid
  out or to work on a program that talks to it. Secrets are generated once into `.devenv/state/kernoid/secrets.env`.
- **`devenv machines …`** – a NixOS server (`server.nix`) with kernoid's NixOS module: PostgreSQL and Garage on the
  host, nginx in front, certificates from Let's Encrypt, mail on 25, 465, 587, 143 and 993.
  [Machines](https://devenv.sh/machines/) are experimental in devenv 2.4.

Copy this directory into a repository of your own, then `devenv update` to pin the inputs (`devenv.lock`).

## On this machine

```sh
devenv up                       # PostgreSQL, Garage, then `kernoid migrate` and `kernoid serve`
devenv shell                    # in another terminal: `kernoid` reads the same configuration and secrets
kernoid bootstrap --host login.kernoid.localhost --domain firma.example --administrator alice@firma.example
```

`http://login.kernoid.localhost:8080/` then opens the instance's login, with a browser that resolves `*.localhost` to
this machine; the link `bootstrap` prints sets Alice's password
([Getting started](https://kernoid.dev/getting-started/)).

## A server

`server.nix` is an example: replace the host names, the SSH key and – if it is not `/dev/sda` – the disk.

1. A fresh server (it boots into NixOS' installer by kexec and **erases the disk** without asking):
   `devenv machines install server`. It writes the hardware report `.machines/server/facter.json` – commit it.
2. The secrets, once, as root on the server (or through sops-nix or agenix – never into `server.nix`, which ends up in
   the Nix store):

   ```sh
   install -d -m 700 /var/lib/kernoid-secrets && cd /var/lib/kernoid-secrets && umask 077
   printf 'KERNOID__ENCRYPTION__MAIN_KEY=%s\nKERNOID__BLOB__ACCESS_KEY_ID=GK%s\nKERNOID__BLOB__SECRET_ACCESS_KEY=%s\n' \
     "$(openssl rand -hex 32)" "$(openssl rand -hex 12)" "$(openssl rand -hex 32)" > kernoid.env
   printf 'GARAGE_RPC_SECRET=%s\n' "$(openssl rand -hex 32)" > garage.env
   ```

   Keep a copy of `KERNOID__ENCRYPTION__MAIN_KEY` apart from the server: without it, stored content cannot be read.
3. `devenv machines deploy server` – and after every change. If kernoid does not answer `/readyz` after the switch,
   the server goes back to the system before (`deploy.healthCheck`).
4. Administer on the server with `kernoid-admin` (as root; the CLI with the service's configuration and secrets):

   ```sh
   kernoid-admin bootstrap --host login.example.org --domain example.org --administrator alice@example.org
   ```

Not covered here: backups (`pg_dump` and the Garage data – docs: Operations), the DNS records of the mail domains
(`kernoid-admin tenant mail-dns`), a reverse DNS name for the server's address.
