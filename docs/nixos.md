---
title: NixOS and devenv
nav_order: 9.5
permalink: /nixos/
---

# NixOS and devenv

The repository is a Nix flake. Besides Docker Compose and the Kubernetes operator ([Operations]({{ '/operations/' |
relative_url }})), it gives

- the packages `kernoid` (the binary with the login UI and the web app built in), `kernoid-relay` ([a relay by itself]({{
  '/relay/' | relative_url }}), with the module `nixosModules.kernoid-relay`), `kernoid-web` and `kernoid-wasm`,
  built with the Rust of `rust-toolchain.toml`: `nix build github:kernoid/kernoid`;
- the NixOS module `nixosModules.kernoid` (`services.kernoid`);
- an example for [devenv](https://devenv.sh) in `deploy/devenv/`: kernoid on one's own machine with `devenv up`, and
  a NixOS server through devenv's machines, which use the same module.

## The NixOS module

```nix
{
  inputs.kernoid.url = "github:kernoid/kernoid";
  outputs = { nixpkgs, kernoid, ... }: {
    nixosConfigurations.server = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [ kernoid.nixosModules.kernoid ./server.nix ];
    };
  };
}
```

```nix
# server.nix
{
  services.garage.environmentFile = "/var/lib/kernoid-secrets/garage.env";   # GARAGE_RPC_SECRET=…
  services.kernoid = {
    enable = true;
    environmentFiles = [ "/var/lib/kernoid-secrets/kernoid.env" ];          # KERNOID__ENCRYPTION__MAIN_KEY=… and the S3 key
    mailCertificate.useACMEHost = "mail.example.org";
    openFirewall = true;
    bootstrap = {                                                           # the first instance, once
      host = "login.example.org";
      domain = "example.org";
      administrator = "alice@example.org";
    };
    settings.smtp = { hostname = "mail.example.org"; listen = "0.0.0.0:25"; };
  };
}
```

What it sets up, with the same separation as Compose:

| Unit | Does |
|---|---|
| `postgresql` | PostgreSQL (the version of `system.stateVersion`; Compose and CI run 18) with the database `kernoid`, owned by `kernoid_owner`; kernoid serves as `kernoid_app`. Both log in over the socket without passwords: the system user `kernoid` only as the runtime role, `kernoid-migrate` as the owner too (`database.createLocally`, on by default) |
| `garage` | Garage, one node, as the object storage, with the bucket `kernoid` and the key from the secrets (`blob.garage.enable`, on while `settings.blob.kind` is `s3`) |
| – | with `settings.blob.kind = "folder"` no object storage: the objects are [files on this host]({{ '/configuration/' | relative_url }}#objects-in-a-folder), in `/var/lib/kernoid/objects` or `settings.blob.path`, for kernoid's user alone |
| `kernoid-migrate` | `kernoid migrate` as the owner, before every start of kernoid |
| `kernoid-bootstrap` | with `bootstrap`: `kernoid bootstrap`, after the migration; it changes nothing once the instance is there |
| `kernoid` | `kernoid serve` with the roles of `settings.roles`; ports below 1024 through `CAP_NET_BIND_SERVICE` |

| Option | Default | Meaning |
|---|---|---|
| `settings` | – | kernoid's [configuration]({{ '/configuration/' | relative_url }}) as Nix, written to a TOML file. `http.listen` is `127.0.0.1:8080` here: behind a reverse proxy on the same host, which `http.trusted_proxies` believes; it sets `X-Forwarded-*` and removes `Forwarded` ([Operations]({{ '/operations/' | relative_url }}#tls-and-reverse-proxies)) |
| `environmentFiles` | – | the secrets as `KERNOID__…` variables, read by systemd as root and passed as credentials – the files may belong to root alone, as sops-nix and agenix write them. Lines of `KEY=value`, taken as they are: nothing in a value is run or expanded, quotes around the whole of it are left out. Never put a secret into `settings`: it would land in the Nix store, and the module refuses those it knows |
| `database.createLocally` | `true` | off: set `settings.database.url` and `migrate_url`, the passwords in `environmentFiles` |
| `blob.garage.enable`, `blob.garage.capacity` | as above, `100G` | off: point `settings.blob` at other S3 storage |
| `mailCertificate.useACMEHost` | – | a certificate of `security.acme` for SMTP, IMAP and LDAP (`mail.tls`); give it the group `kernoid` |
| `bootstrap` | – | the first instance, tenant and administrator (`host`, `domain`, `administrator`, if wanted `instanceName`, `tenantName`, `administratorName`, `serviceAccount`). The administrator's one-time link and the service account's secret are in `/var/lib/kernoid/bootstrap` (mode 0600) |
| `openFirewall` | `false` | open the ports of every listener that is not on a loopback address – with `settings.http.acme` also the one the CA asks (port 80), never that of `settings.http.metrics_listen` |

`kernoid-admin` runs the CLI as root with the service's configuration and secrets – `kernoid-admin instance list`,
`kernoid-admin account password <id>` (the password from standard input). `kernoid-owner` does the same as the owner of the
database, for the commands that need it: `kernoid-owner keys rewrap`, `kernoid-owner privacy bring-back <id>`.

The flake's NixOS test starts the module in a VM, sets up an instance, tenant and accounts with `bootstrap`, and
delivers a message to it on port 25: `nix build .#checks.x86_64-linux.nixos` on Linux with KVM, or
`.#checks.aarch64-darwin.nixos` on a Mac (Apple's virtualisation, with an aarch64-linux builder for the machine).
CI evaluates the flake and systems with its modules (`nix flake check --no-build --all-systems`), and builds nothing but the
web build's packages, whose hash changes with `web/pnpm-lock.yaml`.

## devenv

`deploy/devenv/` and its README: `devenv up` runs kernoid, PostgreSQL and Garage as devenv's processes on one's own
machine; `machines.server` deploys `server.nix` – the NixOS module above, nginx and Let's Encrypt – with
`devenv machines deploy`, and goes back to the system before when kernoid does not answer `/readyz`. Machines are
experimental in devenv 2.4.
