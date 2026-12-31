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
| `backup` | off | the database and the objects every night, on this machine and encrypted on another ([below](#backup-and-the-way-back)) |

`kernoid-admin` runs the CLI as root with the service's configuration and secrets – `kernoid-admin instance list`,
`kernoid-admin account password <id>` (the password from standard input). `kernoid-owner` does the same as the owner of the
database, for the commands that need it: `kernoid-owner keys rewrap`, `kernoid-owner privacy bring-back <id>`.

The flake's NixOS test starts the module in a VM, sets up an instance, tenant and accounts with `bootstrap`, and
delivers a message to it on port 25: `nix build .#checks.x86_64-linux.nixos` on Linux with KVM, or
`.#checks.aarch64-darwin.nixos` on a Mac (Apple's virtualisation, with an aarch64-linux builder for the machine).
CI evaluates the flake and systems with its modules (`nix flake check --no-build --all-systems`), and builds nothing but the
web build's packages, whose hash changes with `web/pnpm-lock.yaml`.

## Backup and the way back

On a machine that runs PostgreSQL itself and keeps the objects in a folder, the module makes the [three parts of a
backup]({{ '/operations/' | relative_url }}#backups):

```nix
{
  services.kernoid = {
    settings.blob.kind = "folder";
    backup = {
      enable = true;
      elsewhere.repository = "rest:https://backup.example.org/kernoid";     # database and objects
      elsewhere.passwordFile = "/var/lib/secrets/restic";
      elsewhere.environmentFile = "/var/lib/secrets/restic.env";            # RESTIC_REST_USERNAME, RESTIC_REST_PASSWORD
      key.repository = "rest:https://elsewhere.example.net/kernoid-key";    # the main key, somewhere else
      key.passwordFile = "/var/lib/secrets/restic-key";
    };
  };
}
```

- **Every night at 02:45** (`startAt`), and with `systemctl start kernoid-backup`: `pg_dump` and the objects in
  `/var/backup/kernoid/latest` (`to`), while kernoid runs. The seven newest stay (`keep`). On the same file system the
  objects take no room twice.
- **Then to another machine**, encrypted here first with [restic](https://restic.net). Everything stays there unless
  `elsewhere.forget` says otherwise. Better let the other machine delete old copies, and this one only add (restic's
  REST server with `--append-only`).
- **The main key never goes with the rest.** With `key`, the `environmentFiles` go to a repository of their own, with a
  password of its own; the module refuses the same one twice. Without `key`, copy the main key by hand. Either way keep
  **both passwords** in a third place, such as a password manager: without them the copies cannot be read.
- **When one fails**, the units in `onFailure` are started. Without any, only `systemctl --failed` and the journal say
  so.
- An S3 store, Garage too, is not in this backup, so the module refuses `backup` with it. **OPEN:** a warning in kernoid
  itself when no backup was made for long.

**The way back,** on the same machine or a new one with the same configuration:

```sh
restic-kernoid-key restore latest --target /              # a new machine: the main key, once the password is in its file
restic-kernoid restore latest --target /var/tmp/back
kernoid-restore /var/tmp/back/var/backup/kernoid/latest   # asks first
rm -r /var/tmp/back
```

`kernoid-restore` stops kernoid, puts the database and the objects back, has everybody [who was erased since the
backup]({{ '/operations/' | relative_url }}#backups) erased again, looks whether the main key opens what is there, and
starts kernoid. If something is wrong, the database from before stays as `kernoid_before` and kernoid stays off; run it
again once the cause is gone. Where the old database is gone, and the objects with it, nobody can tell who was erased
since the backup; the command says so, and they have to be erased again by hand. For a backup still on the machine, name
`/var/backup/kernoid/latest` or one of the older ones beside it. To [bring back somebody]({{ '/operations/' |
relative_url }}#backups) erased by mistake takes the steps by hand.

The test – a loss, somebody erased, a new machine with the wrong main key and with the right one – is
`nix build .#checks.<system>.backup`, run like the one above.

## On uflosc

[uflosc](https://uflosc.org) runs virtual machines on hardware of one's own. The flake makes a whole one with kernoid:
NixOS, PostgreSQL, the objects in a folder, the nightly backup, and SSH for the keys the plan of the cloud names. **It
is for logins, calendars, contacts and files; mail is off:** a port uflosc leads to a machine does not say who connects,
which SMTP has to know. In a flake of your own:

```nix
{
  inputs.kernoid.url = "github:kernoid/kernoid";
  outputs = { kernoid, ... }: {
    nixosConfigurations.login = kernoid.lib.machine "x86_64-linux" [
      {
        services.kernoid = {
          bootstrap = {
            host = "login.example.org";
            domain = "example.org";
            administrator = "alice@example.org";
          };
          backup.elsewhere = { … };   # as above
          backup.key = { … };
        };
      }
    ];
  };
}
```

1. **The image** is `nixosConfigurations.login.config.system.build.uflosc-image`. Name it in the hypervisor's
   configuration, `uflosc.hypervisor.images."kernoid.nixos.server" = …`, and update the hypervisor.
2. **The machine**: plan one in a network, with the image as its recipe, your SSH key, 2 GiB of memory (with one person
   and a file of 200 MB the whole machine used at most 0.6), a disk with room for the files and for updates (the system
   alone takes 2.1 GiB), and the web address `login.example.org` at port 8080. TLS is uflosc's. If the machine for the
   backups has a private address, set what the network reaches outside to everything (`"outside": "all"`).
3. **The main key** is made on the machine, never in the image: whoever can read the hypervisor's files could read it.
   Until it is there, kernoid does not start.

   ```sh
   (umask 077; echo "KERNOID__ENCRYPTION__MAIN_KEY=$(openssl rand -hex 32)" > /var/lib/secrets/kernoid.env)
   systemctl start kernoid
   cat /var/lib/kernoid/bootstrap    # the administrator's link, good once
   ```

4. **Who asks**: kernoid believes what the hosts of the cloud say about that (`10.201.0.0/16`, where no machine can send
   from). If the hypervisor itself takes the requests from the internet, they come from its address in the machine's
   network: add that to `settings.http.trusted_proxies`, such as `10.10.0.1/32`. Otherwise everybody shares one limit
   for requests without a login.
5. **Its own messages**, such as links for a new password, need a server that sends them:
   `settings.mail.notification_relay`, the password in the file with the main key.

**Updates happen in the machine.** A new image is for new machines only; one that is there keeps its disk. From the
computer with the flake, over the hypervisor if the machine cannot be reached directly:

```sh
ssh -J root@<hypervisor> root@<machine> systemctl start kernoid-backup
NIX_SSHOPTS="-J root@<hypervisor>" nixos-rebuild switch --flake .#login --target-host root@<machine>
```

`nixos-rebuild switch --rollback` with the same options is the way back for the system, not for the data: an older
kernoid refuses a newer schema ([Upgrading]({{ '/operations/' | relative_url }}#upgrading)), and then the backup from
before the update has to be restored.

**A machine from a new image**, after a loss or to start over: turn the old one off, take the web address from it and
plan the new one with it. Put the two passwords of the backups into their files and follow [the way
back](#backup-and-the-way-back).

## devenv

`deploy/devenv/` and its README: `devenv up` runs kernoid, PostgreSQL and Garage as devenv's processes on one's own
machine; `machines.server` deploys `server.nix` – the NixOS module above, nginx and Let's Encrypt – with
`devenv machines deploy`, and goes back to the system before when kernoid does not answer `/readyz`. Machines are
experimental in devenv 2.4.
