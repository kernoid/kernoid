# SPDX-License-Identifier: AGPL-3.0-or-later
# A virtual machine of uflosc (https://uflosc.org) that is a server of kernoid, for `lib.machine` in flake.nix: logins,
# calendars and files, and no mail yet – uflosc does not tell a machine who connects to a port, which SMTP has to know. TLS is
# uflosc's: its gateway takes the requests for the web address and passes them on to the port here.
{ lib, pkgs, ... }:

{
  services.kernoid = {
    enable = true;
    # Not in the image, which others can read: made on the machine. Until it is there, kernoid does not start.
    environmentFiles = lib.mkDefault [ "/var/lib/secrets/kernoid.env" ];
    settings = {
      services.mail = lib.mkDefault false;
      blob.kind = lib.mkDefault "folder";
      http.listen = lib.mkDefault "0.0.0.0:8080";
      # The hosts of the cloud among themselves, the gateway one of them; no machine can send from there.
      http.trusted_proxies = lib.mkDefault [ "10.201.0.0/16" ];
    };
    openFirewall = lib.mkDefault true;
    backup.enable = lib.mkDefault true;
  };
  # Makes the main key (docs/nixos.md).
  environment.systemPackages = [ pkgs.openssl ];
  systemd.tmpfiles.settings.kernoid-secrets."/var/lib/secrets".d.mode = "0711";

  # Every update leaves the system before it, for the way back: as many as fit where the machine starts from, and a month.
  boot.loader.systemd-boot.configurationLimit = lib.mkDefault 5;
  nix.gc = {
    automatic = lib.mkDefault true;
    options = lib.mkDefault "--delete-older-than 30d";
  };
}
