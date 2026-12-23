# SPDX-License-Identifier: AGPL-3.0-or-later
# The NixOS module in a VM: PostgreSQL and Garage on the host, the schema migrated, kernoid serving HTTP and the MX on
# port 25; an instance, tenant and accounts made by services.kernoid.bootstrap, and a message accepted for that account.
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
          # Values are taken as they are, whatever a shell would make of them.
          KERNOID__MAIL__NOTIFICATION_FROM="no-reply@firma.test"
          UNRELATED=$(touch /tmp/evaluated) `touch /tmp/evaluated`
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
        bootstrap = {
          host = "login.kernoid.test";
          domain = "firma.test";
          administrator = "alice@firma.test";
          tenantName = "Firma 100%";
          serviceAccount = "tofu";
        };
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

    # The first instance is set up, once; its secrets are in a file of kernoid's, not in the journal.
    machine.wait_until_succeeds("test -s /var/lib/kernoid/bootstrap")
    result = machine.succeed("cat /var/lib/kernoid/bootstrap")
    assert "login.kernoid.test:8080/login/password#kpl1." in result and "kss1." in result, result
    assert machine.succeed("stat -c '%U %a' /var/lib/kernoid/bootstrap").strip() == "kernoid 600"
    machine.fail("journalctl -u kernoid-bootstrap | grep -E 'kpl1|kss1'")
    machine.succeed("kernoid-admin tenant list $(kernoid-admin instance list | awk '{print $1}') | grep 'Firma 100%'")
    machine.succeed("systemctl restart kernoid-bootstrap")
    assert machine.succeed("cat /var/lib/kernoid/bootstrap") == result

    # The environment files were read, not run.
    machine.fail("test -e /tmp/evaluated")
    # The owner's commands work as the owner.
    machine.succeed("kernoid-owner keys status")

    # The login UI and the web app are built in, served for the instance's host.
    machine.succeed("curl -sf -H 'Host: login.kernoid.test' localhost:8080/login/ | grep -qi '<html'")
    machine.succeed("curl -sf -H 'Host: login.kernoid.test' localhost:8080/app/ | grep -qi '<html'")

    # The MX accepts mail for the account on port 25 (CAP_NET_BIND_SERVICE) and refuses an unknown recipient.
    machine.succeed("python3 /etc/kernoid-test/smtp-check.py")
  '';
}
