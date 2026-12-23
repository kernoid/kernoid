# SPDX-License-Identifier: AGPL-3.0-or-later
# services.kernoid-relay: the relay of end-to-end encrypted spaces by itself (docs/relay.md) on NixOS – one unit, its file
# in /var/lib/kernoid-relay. `kernoid-relay-admin` runs the program's commands as its user, e.g. `kernoid-relay-admin keys
# add NAME`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.kernoid-relay;
  toml = pkgs.formats.toml { };
  configFile = toml.generate "kernoid-relay.toml" cfg.settings;
  admin = pkgs.writeShellScriptBin "kernoid-relay-admin" ''
    exec ${pkgs.util-linux}/bin/runuser -u kernoid-relay -- ${lib.getExe cfg.package} --config ${configFile} "$@"
  '';
in
{
  options.services.kernoid-relay = {
    enable = lib.mkEnableOption "a relay of kernoid's end-to-end encrypted spaces by itself";
    package = lib.mkOption {
      type = lib.types.package;
      description = "The package of the program kernoid-relay.";
    };
    settings = lib.mkOption {
      type = lib.types.submodule {
        freeformType = toml.type;
        options.data = lib.mkOption {
          type = lib.types.str;
          default = "/var/lib/kernoid-relay";
          description = "The directory of the relay's file.";
        };
      };
      default = { };
      example = {
        domains = [ "example" ];
        http.trusted_proxies = [ "127.0.0.1/32" ];
      };
      description = "The configuration (docs/relay.md). No secrets: they would be in the Nix store.";
    };
    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "A file with KERNOID_RELAY__… variables, e.g. KERNOID_RELAY__DATABASE__URL.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.kernoid-relay = {
      isSystemUser = true;
      group = "kernoid-relay";
    };
    users.groups.kernoid-relay = { };
    environment.systemPackages = [ admin ];

    systemd.services.kernoid-relay = {
      description = "kernoid's relay of end-to-end encrypted spaces";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "exec";
        User = "kernoid-relay";
        Group = "kernoid-relay";
        StateDirectory = "kernoid-relay";
        StateDirectoryMode = "0700";
        UMask = "0077";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        ExecStart = "${lib.getExe cfg.package} --config ${configFile} serve";
        Restart = "on-failure";
        RestartSec = 5;
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        SystemCallArchitectures = "native";
      };
    };
  };
}
