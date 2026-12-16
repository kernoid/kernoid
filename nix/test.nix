# SPDX-License-Identifier: AGPL-3.0-or-later
# The NixOS module in a VM: PostgreSQL and Garage on the host, the schema migrated, kernoid serving HTTP and the MX on
# port 25; an instance, tenant and account made with kernoid-admin, and a message accepted for that account.
# `nix build .#checks.<system>.nixos`: on Linux with KVM, on a Mac with Apple's virtualisation and an aarch64-linux
# builder for the machine (nixpkgs' tests with macOS hosts).
{ module }:
{
  name = "kernoid";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ module ];
      virtualisation.memorySize = 2048;
      virtualisation.diskSize = 4096;

      # Test values only – on a real host these files come from sops-nix, agenix or the operator's hand.
      environment.etc."kernoid/secrets.env" = {
        mode = "0400";
        text = ''
          KERNOID__ENCRYPTION__MAIN_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
          KERNOID__BLOB__ACCESS_KEY_ID=GK0123456789abcdef01234567
          KERNOID__BLOB__SECRET_ACCESS_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        '';
      };
      environment.etc."kernoid/garage.env" = {
        mode = "0400";
        text = ''
          GARAGE_RPC_SECRET=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
        '';
      };

      services.garage.environmentFile = "/etc/kernoid/garage.env";
      services.kernoid = {
        enable = true;
        environmentFiles = [ "/etc/kernoid/secrets.env" ];
        openFirewall = true;
        settings = {
          http.public_scheme = "http";
          http.public_port = 8080;
          smtp = {
            hostname = "mail.kernoid.test";
            listen = "0.0.0.0:25";
          };
        };
      };

      environment.etc."kernoid-test/smtp-check.py".text = ''
        import smtplib

        with smtplib.SMTP("127.0.0.1", 25) as s:
            s.sendmail("bob@example.org", ["alice@firma.test"], "Subject: Hello\r\n\r\nHello Alice\r\n")
            try:
                s.sendmail("bob@example.org", ["nobody@firma.test"], "Subject: Hello\r\n\r\nHello\r\n")
            except smtplib.SMTPRecipientsRefused:
                pass
            else:
                raise SystemExit("an unknown recipient was accepted")
      '';

      environment.systemPackages = [
        pkgs.curl
        pkgs.python3
      ];
    };

  testScript = ''
    import json

    machine.wait_for_unit("kernoid.service")
    machine.wait_for_open_port(8080)
    machine.wait_for_open_port(25)

    ready = json.loads(machine.succeed("curl -sf localhost:8080/readyz"))
    assert ready == {"database": "ok", "blob": "ok"}, ready

    # The runtime role serves; only kernoid-migrate's user may log in as the owner.
    machine.fail("sudo -u kernoid psql -h /run/postgresql -U kernoid_owner -d kernoid -c 'select 1'")

    out = machine.succeed("kernoid-admin instance add --name Test --domain login.kernoid.test")
    machine.log(out)
    instance = machine.succeed("kernoid-admin instance list").split()[0]
    tenant = machine.succeed(f"kernoid-admin tenant add {instance} --name Firma").strip().split()[-1]
    machine.succeed(f"kernoid-admin tenant add-domain {tenant} firma.test")
    machine.succeed(f"kernoid-admin tenant verify-domain {tenant} firma.test --trust")
    machine.succeed(f"kernoid-admin account add {tenant} alice@firma.test --name Alice")

    # The login UI and the web app are built in, served for the instance's host.
    machine.succeed("curl -sf -H 'Host: login.kernoid.test' localhost:8080/login/ | grep -qi '<html'")
    machine.succeed("curl -sf -H 'Host: login.kernoid.test' localhost:8080/app/ | grep -qi '<html'")

    # The MX accepts mail for the account on port 25 (CAP_NET_BIND_SERVICE) and refuses an unknown recipient.
    machine.succeed("python3 /etc/kernoid-test/smtp-check.py")
  '';
}
