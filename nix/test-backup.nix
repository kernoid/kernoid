# SPDX-License-Identifier: AGPL-3.0-or-later
# The backup of the NixOS module and the way back, in virtual machines: a server with accounts, a calendar and a file is
# copied, encrypted, to another machine, its main key to another place. It gets the backup back itself – who was erased since
# then goes again – and a new machine takes over: with the wrong main key it refuses, with the right one all is there.
# `nix build .#checks.<system>.backup`, as nix/test.nix.
{ module }:
{
  name = "kernoid-backup";

  defaults =
    { nodes, ... }:
    {
      networking.hosts.${nodes.elsewhere.networking.primaryIPAddress} = [ "elsewhere" ];
    };

  nodes =
    let
      server = key: {
        imports = [ module ];
        virtualisation.memorySize = 2048;
        virtualisation.diskSize = 4096;
        # For this test only. In a file one can change, as on a real machine.
        systemd.tmpfiles.settings.secrets = {
          "/var/lib/secrets/kernoid.env".f = {
            mode = "0400";
            argument = "KERNOID__ENCRYPTION__MAIN_KEY=${key}";
          };
          "/var/lib/secrets/restic".f = {
            mode = "0400";
            argument = "for the content";
          };
          "/var/lib/secrets/restic-key".f = {
            mode = "0400";
            argument = "for the key";
          };
        };
        networking.hosts."127.0.0.1" = [ "login.kernoid.test" ];
        services.kernoid = {
          enable = true;
          environmentFiles = [ "/var/lib/secrets/kernoid.env" ];
          bootstrap = {
            host = "login.kernoid.test";
            domain = "firma.test";
            administrator = "alice@firma.test";
          };
          settings = {
            blob.kind = "folder";
            services.mail = false;
            http.public_scheme = "http";
            http.public_port = 8080;
          };
          backup = {
            enable = true;
            keep = 2;
            elsewhere.repository = "rest:http://elsewhere:8000/kernoid";
            elsewhere.passwordFile = "/var/lib/secrets/restic";
            key.repository = "rest:http://elsewhere:8000/key";
            key.passwordFile = "/var/lib/secrets/restic-key";
          };
        };
      };
    in
    {
      old = server "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
      new = server "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
      elsewhere = {
        services.restic.server = {
          enable = true;
          appendOnly = true;
          listenAddress = "8000";
          extraFlags = [ "--no-auth" ];
        };
        networking.firewall.allowedTCPPorts = [ 8000 ];
      };
    };

  testScript = ''
    import re

    FOLDER = "/var/lib/kernoid/objects"
    BACKUPS = "/var/backup/kernoid"
    SITE = "http://login.kernoid.test:8080"
    PASSWORD = "correct horse battery staple"


    def id_in(text):
        found = re.search(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", text)
        assert found, text
        return found.group()


    def ready(machine):
        machine.wait_until_succeeds(f"curl -sSf {SITE}/readyz", timeout=120)


    def accounts(machine):
        instance = id_in(machine.succeed("kernoid-admin instance list"))
        tenant = id_in(machine.succeed(f"kernoid-admin tenant list {instance}"))
        return tenant, machine.succeed(f"kernoid-admin account list {tenant}")


    def dav(machine, person, more):
        return machine.succeed(f"curl -sSf -u '{person}@firma.test:{PASSWORD}' {more} {SITE}/webdav/{person}@firma.test/big.bin")


    def backed_up(times):
        old.succeed("systemctl start kernoid-backup")
        for unit in ("restic-backups-kernoid", "restic-backups-kernoid-key"):
            old.wait_until_succeeds(f"systemctl show -P ActiveState {unit} | grep -x inactive", timeout=120)
            old.succeed(f"systemctl show -P Result {unit} | grep -x success")
        for repository in ("kernoid", "key"):
            elsewhere.wait_until_succeeds(f"test $(ls /var/lib/restic/{repository}/snapshots | wc -l) = {times}", timeout=60)


    start_all()
    elsewhere.wait_for_unit("multi-user.target")
    for machine in (old, new):
        machine.wait_for_unit("kernoid.service")
        ready(machine)
        machine.wait_until_succeeds("test -s /var/lib/kernoid/bootstrap")

    with subtest("two people with a file each"):
        tenant, listed = accounts(old)
        ids = {"alice": id_in(listed)}
        ids["bob"] = id_in(old.succeed(f"kernoid-admin account add {tenant} bob@firma.test --name Bob"))
        for person, account in ids.items():
            old.succeed(f"kernoid-admin account grant-service {account} files")
            old.succeed(f"printf %s '{PASSWORD}' | kernoid-admin account password {account}")
            old.succeed(f"head -c 3000000 /dev/urandom > /root/{person}.bin")
            dav(old, person, f"-T /root/{person}.bin")

    with subtest("the backup: whole, for root alone, without room for the objects, and elsewhere unreadable"):
        backed_up(1)
        assert old.succeed(f"stat -c '%U %a' {BACKUPS}").strip() == "root 700"
        old.succeed(f"pg_restore --list {BACKUPS}/latest/kernoid.dump | grep events")
        objects = old.succeed(f"cd {FOLDER} && find . -type f -not -path './.unfinished/*' | sort")
        assert objects and objects == old.succeed(f"cd {BACKUPS}/latest/objects && find . -type f | sort")
        old.fail(f"find {BACKUPS}/latest/objects -type f -links 1 | grep .")
        elsewhere.fail("grep -rE 'MAIN_KEY|kernoid.dump|firma.test' /var/lib/restic")
        old.fail("restic-kernoid ls latest | grep secrets")
        old.succeed("restic-kernoid-key ls latest | grep -x /var/lib/secrets/kernoid.env")

    with subtest("the oldest go"):
        dav(old, "alice", "-T /root/alice.bin")
        backed_up(2)
        old.succeed("sleep 1")
        backed_up(3)
        assert old.succeed(f"ls {BACKUPS} | wc -l").strip() == "2"

    with subtest("the same machine gets it back: what was deleted is there, who was erased goes again"):
        tenant, _ = accounts(old)
        old.succeed(f"kernoid-admin privacy periods {tenant} --grace 0")
        old.succeed(f"kernoid-admin privacy request {ids['bob']} erase")
        old.wait_until_succeeds(f"test -z \"$(kernoid-admin privacy requests {tenant} --open)\"", timeout=120)
        assert "bob@" not in accounts(old)[1]
        dav(old, "alice", "-X DELETE")
        old.succeed(f"kernoid-restore --yes {BACKUPS}/latest >&2")
        ready(old)
        dav(old, "alice", "-o /root/back.bin")
        old.succeed("cmp /root/alice.bin /root/back.bin")
        old.wait_until_succeeds(f"kernoid-admin account list {tenant} > people && ! grep bob@ people", timeout=120)
        old.succeed("test ! -e /var/lib/kernoid-restore")
        old.succeed("sudo -u postgres psql -l > databases && grep kernoid databases && ! grep -E 'kernoid_(before|restored)' databases")

    with subtest("a new machine with another main key refuses, and keeps what it has"):
        new.succeed("restic-kernoid restore latest --target /var/tmp/back")
        said = new.fail(f"kernoid-restore --yes /var/tmp/back{BACKUPS}/latest 2>&1")
        assert "kernoid_before" in said, said
        new.fail("systemctl is-active kernoid")

    with subtest("with the main key from its own place all is there"):
        new.succeed("restic-kernoid-key restore latest --target /")
        assert "000102" in new.succeed("cat /var/lib/secrets/kernoid.env")
        new.succeed(f"kernoid-restore --yes /var/tmp/back{BACKUPS}/latest >&2")
        ready(new)
        assert "bob@" in accounts(new)[1]
        old.succeed("cp /root/alice.bin /tmp/shared/")
        dav(new, "alice", "-o /root/back.bin")
        new.succeed("cmp /tmp/shared/alice.bin /root/back.bin")
        dav(new, "alice", "-T /tmp/shared/alice.bin")

    with subtest("without a database from before it says who may have to be erased again"):
        new.succeed(f"systemctl stop kernoid && sudo -u postgres dropdb kernoid && rm -r {FOLDER}/*")
        said = new.succeed(f"kernoid-restore --yes /var/tmp/back{BACKUPS}/latest 2>&1")
        assert "has to be erased again" in said, said
        ready(new)
        assert "bob@" in accounts(new)[1]
        dav(new, "alice", "-o /root/again.bin")
        new.succeed("cmp /tmp/shared/alice.bin /root/again.bin")

    with subtest("with the objects from before kernoid's own list tells it"):
        new.succeed(f"kernoid-admin privacy periods {tenant} --grace 0")
        new.succeed(f"kernoid-admin privacy request {ids['bob']} erase")
        new.wait_until_succeeds(f"test -z \"$(kernoid-admin privacy requests {tenant} --open)\"", timeout=120)
        new.wait_until_succeeds(f"ls {FOLDER}/tenants/*/privacy/erased-subjects*", timeout=60)
        new.succeed("systemctl stop kernoid && sudo -u postgres dropdb kernoid")
        said = new.succeed(f"kernoid-restore --yes /var/tmp/back{BACKUPS}/latest 2>&1")
        assert "has to be erased again" not in said, said
        ready(new)
        new.wait_until_succeeds(f"kernoid-admin account list {tenant} > people && ! grep bob@ people", timeout=120)
        new.succeed("rm -r /var/tmp/back")

    with subtest("nothing failed on the way"):
        for machine in (old, new):
            failed = machine.succeed("systemctl --failed --plain --no-legend").strip()
            assert not failed, failed
  '';
}
