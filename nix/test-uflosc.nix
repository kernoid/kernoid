# SPDX-License-Identifier: AGPL-3.0-or-later
# kernoid as a virtual machine on a hypervisor of uflosc: planned over uflosc's API, reached at a web address with HTTPS. It
# gets its main key on the machine, is updated in place, keeps everything over a restart of the host, and is replaced by
# a machine from a new image and the copies of its backup. Needs KVM inside KVM: on Linux only.
{ uflosc, machine }:
{ pkgs, lib, ... }:

let
  # The authority of the hypervisor's web addresses, instead of Let's Encrypt.
  authority = pkgs.runCommand "authority" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl ecparam -name prime256v1 -genkey -noout -out $out/root.key
    openssl req -x509 -new -key $out/root.key -days 36500 -subj "/CN=For this test only" -out $out/root.crt
  '';

  # The machine as docs/nixos.md describes it, before an update and after it.
  machines =
    nodes:
    let
      settings = {
        services.kernoid = {
          bootstrap = {
            host = "login.example.org";
            domain = "example.org";
            administrator = "ada@example.org";
          };
          # Here one machine is hypervisor and gateway: requests come from its address in the network.
          settings.http.trusted_proxies = [ "10.10.0.1/32" ];
          backup = {
            elsewhere.repository = "rest:http://desk:8000/kernoid";
            elsewhere.passwordFile = "/var/lib/secrets/restic";
            key.repository = "rest:http://desk:8000/key";
            key.passwordFile = "/var/lib/secrets/restic-key";
          };
        };
        networking.hosts.${nodes.desk.networking.primaryIPAddress} = [ "desk" ];
      };
    in
    {
      before = (machine [ settings ]).config.system.build;
      after =
        (machine [
          settings
          { environment.etc.updated.text = "yes"; }
        ]).config.system.build;
    };
in
{
  name = "kernoid-uflosc";

  nodes.host =
    { nodes, ... }:
    {
      imports = [
        "${uflosc}/nix/hypervisor.nix"
        "${uflosc}/nix/link.nix"
      ];
      networking.useNetworkd = true;
      virtualisation = {
        cores = 4;
        memorySize = 5120;
        diskSize = 32768;
        qemu.options = [ "-cpu host" ];
      };
      environment.systemPackages = [ pkgs.jq ];
      uflosc.hypervisor = {
        enable = true;
        source = uflosc;
        images."kernoid.nixos.server" = (machines nodes).before.uflosc-image;
        images."kernoid.nixos.new" = (machines nodes).after.uflosc-image;
      };
      # There is no internet, so the certificates are of an authority the desk trusts.
      uflosc.ways.authority = "internal";
      systemd.services.uflosc-ways.serviceConfig.ExecStartPre = "+${pkgs.writeShellScript "authority" ''
        to=/var/lib/uflosc-ways/pki/authorities/local
        [ -e $to/root.crt ] && exit
        mkdir -p $to
        cp ${authority}/root.crt $to/root.crt
        cp ${authority}/root.key $to/root.key
        chown -R --reference=/var/lib/uflosc-ways/. /var/lib/uflosc-ways/pki
        chmod -R u=rwX,go= /var/lib/uflosc-ways/pki
      ''}";
      # The update is built elsewhere and copied.
      system.extraDependencies = [ (machines nodes).after.toplevel ];
    };

  # A person's computer; also where the backups are copied to.
  nodes.desk =
    { nodes, ... }:
    {
      security.pki.certificateFiles = [ "${authority}/root.crt" ];
      networking.hosts.${nodes.host.networking.primaryIPAddress} = [ "login.example.org" ];
      services.restic.server = {
        enable = true;
        appendOnly = true;
        listenAddress = "8000";
        extraFlags = [ "--no-auth" ];
      };
      networking.firewall.allowedTCPPorts = [ 8000 ];
    };

  testScript =
    { nodes, ... }:
    ''
      import json
      import re
      import shlex

      API = "http://127.0.0.1:18110/api/v1"
      HOST = "${nodes.host.networking.primaryIPAddress}"
      ARCH = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}"
      NEW = "${(machines nodes).after.toplevel}"
      SITE = "https://login.example.org"
      BACKUP = "/var/backup/kernoid/latest"
      PASSWORD = "correct horse battery staple"
      SSH = "-i /root/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"


      class Machine:
          """A machine of uflosc, used from its host."""

          def __init__(self, name, recipe):
              self.plan = {
                  "name": name, "system": "nixos", "arch": ARCH, "cpus": 2, "memory_mib": 2048, "disk_gib": 10,
                  "host": here["id"], "recipe": recipe, "networks": [network["id"]], "ssh_keys": [key],
                  "ways": [{"name": "login.example.org", "port": 8080, "host": here["id"]}],
              }
              vm = api("POST", "/vms", self.plan)
              self.id, self.address = vm["id"], vm["interfaces"][0]["address"]
              self.power(True)
              host.wait_until_succeeds(self.command("systemctl is-active sshd"), timeout=180)

          def power(self, on):
              api("PUT", f"/vms/{self.id}/power", {"on": on})

          def command(self, command):
              return f"ssh -n {SSH} root@{self.address} {shlex.quote(command)}"

          def succeed(self, command):
              return host.succeed(self.command(command))

          def secret(self, name, text):
              self.succeed(f"install -m 0400 /dev/null /var/lib/secrets/{name} && echo {shlex.quote(text)} > /var/lib/secrets/{name}")

          def backed_up(self, times):
              self.succeed("systemctl start kernoid-backup")
              for repository in ("kernoid", "key"):
                  desk.wait_until_succeeds(f"test $(ls /var/lib/restic/{repository}/snapshots | wc -l) = {times}", timeout=120)
              for unit in ("restic-backups-kernoid", "restic-backups-kernoid-key"):
                  host.wait_until_succeeds(self.command(f"systemctl show -P ActiveState {unit} | grep -x inactive"), timeout=120)


      def api(method, path, body=None):
          data = f"-d {shlex.quote(json.dumps(body))}" if body is not None else ""
          status, said = host.execute(
              f"curl -sS --fail-with-body -X {method} -H 'kernoid-csrf: 1' -H 'content-type: application/json' {data} {API}{path}"
          )
          assert status == 0, f"{method} {path}: {said}"
          return json.loads(said) if said else None


      def id_in(text):
          found = re.search(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", text)
          assert found, text
          return found.group()


      def ready(seconds=120):
          desk.wait_until_succeeds(f"curl -sSf {SITE}/readyz", timeout=seconds)


      def dav(more):
          return desk.succeed(f"curl -sSf -u 'ada@example.org:{PASSWORD}' {more} {SITE}/webdav/ada@example.org/big.bin")


      def everything_there():
          dav("-o back.bin")
          desk.succeed("cmp big.bin back.bin")


      start_all()
      host.wait_for_unit("multi-user.target")
      desk.wait_for_unit("multi-user.target")
      host.wait_until_succeeds(f"curl -s {API}/cloud | jq -e '.host_agents[0].facts.recipes | length == 2'", timeout=60)

      with subtest("the machine is planned with a web address, made and started"):
          host.succeed("ssh-keygen -q -t ed25519 -N \"\" -f /root/key")
          key = host.succeed("cat /root/key.pub").strip()
          here = api("GET", "/cloud")["hosts"][0]
          api("PUT", f"/hosts/{here['id']}", {
              "name": here["name"], "system": "linux", "arch": ARCH, "driver": "hypervisor", "endpoint": f"{HOST}:51820",
          })
          # The others here have private addresses, which "internet" would keep it from.
          network = api("POST", "/networks", {"name": "inside", "outside": "all"})
          assert network["cidr"] == "10.10.0.0/24", network
          login = Machine("login", "kernoid.nixos.server")

      with subtest("without a main key there is no kernoid; with one there is"):
          assert login.succeed("systemctl is-active kernoid || true").strip() != "active"
          login.succeed("(umask 077; echo KERNOID__ENCRYPTION__MAIN_KEY=$(head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \\n') > /var/lib/secrets/kernoid.env)")
          login.secret("restic", "for the content")
          login.secret("restic-key", "for the key")
          login.succeed("systemctl start kernoid")
          ready()

      with subtest("someone has a password and a file, over the web address"):
          instance = id_in(login.succeed("kernoid-admin instance list"))
          tenant = id_in(login.succeed(f"kernoid-admin tenant list {instance}"))
          ada = id_in(login.succeed(f"kernoid-admin account list {tenant}"))
          login.succeed(f"kernoid-admin account grant-service {ada} files")
          login.succeed(f"printf %s '{PASSWORD}' | kernoid-admin account password {ada}")
          desk.succeed("head -c 30000000 /dev/urandom > big.bin")
          dav("-T big.bin")
          everything_there()
          said = json.loads(desk.succeed(f"curl -sSf {SITE}/.well-known/openid-configuration"))
          assert said["issuer"] == SITE, said
          desk.succeed(f"curl -sSf {SITE}/login/ | grep -i '<html'")

      with subtest("from outside nothing but the web address leads to it"):
          desk.fail(f"curl -s -m 5 http://{login.address}:8080/")
          desk.fail(f"curl -s -m 5 http://{HOST}:8080/")

      with subtest("an update, in place"):
          login.backed_up(1)
          host.succeed(f"NIX_SSHOPTS='{SSH}' nix-copy-closure --to root@{login.address} {NEW}")
          login.succeed(f"nix-env -p /nix/var/nix/profiles/system --set {NEW} && {NEW}/bin/switch-to-configuration switch")
          login.succeed("test -e /etc/updated")
          ready()
          everything_there()

      with subtest("after a restart of the host it runs again, updated, with everything"):
          host.shutdown()
          host.start()
          ready(240)
          login.succeed("test -e /etc/updated")
          everything_there()
          assert not login.succeed("systemctl --failed --plain --no-legend").strip()
          print(login.succeed("free -m; df -h / /boot; systemctl show -P MemoryPeak kernoid postgresql"))

      with subtest("a machine from a new image takes over, with the copies of the backup"):
          login.backed_up(2)
          login.power(False)
          host.wait_until_fails("systemctl is-active 'uflosc-vm@*'", timeout=150)
          api("PUT", f"/vms/{login.id}", login.plan | {"ways": []})
          login = Machine("login2", "kernoid.nixos.new")
          login.secret("restic", "for the content")
          login.secret("restic-key", "for the key")
          login.succeed("restic-kernoid-key restore latest --target /")
          login.succeed("restic-kernoid restore latest --target /var/tmp/back")
          login.succeed(f"kernoid-restore --yes /var/tmp/back{BACKUP} && rm -r /var/tmp/back")
          ready()
          everything_there()
          dav("-T big.bin")
          assert not login.succeed("systemctl --failed --plain --no-legend").strip()
    '';
}
