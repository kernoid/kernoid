# SPDX-License-Identifier: AGPL-3.0-or-later
# An example NixOS server with kernoid, for `devenv machines` (devenv.nix) – or, without devenv, for a flake's
# nixosConfigurations. Replace every example.org and the SSH key; the hardware comes from the facter report
# `devenv machines install` writes, the disk layout from disko below.
#
# Secrets: /var/lib/kernoid-secrets/kernoid.env and garage.env are not made here – put them there once by hand
# (README.md) or let sops-nix or agenix write them. Never into this file: it ends up in the Nix store.
{ inputs, pkgs, ... }:
{
  imports = [ inputs.kernoid.nixosModules.kernoid ];

  system.stateVersion = "26.11";
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  # One disk, EFI and ext4 (disko). `devenv machines install` erases it.
  disko.devices.disk.main = {
    device = "/dev/sda";
    type = "disk";
    content = {
      type = "gpt";
      partitions = {
        ESP = {
          size = "512M";
          type = "EF00";
          content = {
            type = "filesystem";
            format = "vfat";
            mountpoint = "/boot";
            mountOptions = [ "umask=0077" ];
          };
        };
        root = {
          size = "100%";
          content = {
            type = "filesystem";
            format = "ext4";
            mountpoint = "/";
          };
        };
      };
    };
  };

  networking.hostName = "kernoid";
  services.openssh.enable = true;
  users.users.root.openssh.authorizedKeys.keys = [ "ssh-ed25519 AAAA… you@example.org" ];
  environment.systemPackages = [ pkgs.curl ];

  # Certificates from Let's Encrypt: the instance's host through nginx, the mail host for SMTP and IMAP.
  security.acme = {
    acceptTerms = true;
    defaults.email = "ops@example.org";
    certs."mail.example.org" = {
      webroot = "/var/lib/acme/acme-challenge";
      group = "kernoid"; # kernoid reads it; nginx only answers the challenge
    };
  };

  services.nginx = {
    enable = true;
    recommendedProxySettings = true;
    recommendedTlsSettings = true;
    virtualHosts."login.example.org" = {
      enableACME = true;
      forceSSL = true;
      locations."/" = {
        proxyPass = "http://127.0.0.1:8080";
        proxyWebsockets = true;
        # recommendedProxySettings sets X-Forwarded-*, which kernoid reads; Forwarded would be the client's.
        extraConfig = ''
          client_max_body_size 0;
          proxy_set_header Forwarded "";
        '';
      };
    };
    # Only for the HTTP-01 challenge of the mail host's certificate.
    virtualHosts."mail.example.org".locations."/.well-known/acme-challenge".root =
      "/var/lib/acme/acme-challenge";
  };
  networking.firewall.allowedTCPPorts = [
    80
    443
  ];

  services.garage.environmentFile = "/var/lib/kernoid-secrets/garage.env";
  services.kernoid = {
    enable = true;
    environmentFiles = [ "/var/lib/kernoid-secrets/kernoid.env" ];
    mailCertificate.useACMEHost = "mail.example.org";
    openFirewall = true;
    settings = {
      smtp = {
        hostname = "mail.example.org";
        listen = "0.0.0.0:25";
        submission_listen = "0.0.0.0:587";
        submissions_listen = "0.0.0.0:465";
      };
      imap = {
        listen = "0.0.0.0:143";
        tls_listen = "0.0.0.0:993";
      };
    };
  };
}
