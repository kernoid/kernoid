# SPDX-License-Identifier: AGPL-3.0-or-later
# Systems with the modules, evaluated and not built: `nix flake check --no-build` finds what the modules do not know of
# kernoid's configuration, and assertions that fail. nix/test.nix runs one of them.
{
  nixpkgs,
  modules,
  system,
}:
let
  inherit (nixpkgs) lib;
  evaluated =
    name: config:
    let
      machine = lib.nixosSystem {
        inherit system;
        modules = [
          modules.kernoid
          modules.kernoid-relay
          {
            boot.isContainer = true;
            system.stateVersion = lib.trivial.release;
          }
          config
        ];
      };
    in
    # The path alone: what it names is not built.
    "${name}: ${builtins.unsafeDiscardStringContext machine.config.system.build.toplevel.drvPath}";
  kernoid = settings: {
    services.garage.environmentFile = "/run/secrets/garage.env";
    services.kernoid = {
      enable = true;
      environmentFiles = [ "/run/secrets/kernoid.env" ];
      openFirewall = true;
      inherit settings;
    };
  };
in
nixpkgs.legacyPackages.${system}.writeText "kernoid-systems" (
  lib.concatLines (
    lib.mapAttrsToList evaluated {
      s3 = kernoid { };
      folder = kernoid {
        blob.kind = "folder";
        http.metrics_listen = "127.0.0.1:9100";
        smtp.hostname = "mail.example.org";
        imap = { };
        ldap = { };
      };
      folder-elsewhere = kernoid {
        blob = {
          kind = "folder";
          path = "/srv/kernoid";
        };
      };
      database = kernoid {
        blob.kind = "database";
        services = {
          mail = false;
          calendars = false;
          files = false;
        };
      };
      relay.services.kernoid-relay.enable = true;
    }
  )
)
