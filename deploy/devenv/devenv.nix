# SPDX-License-Identifier: AGPL-3.0-or-later
# kernoid with devenv – two things in one file:
#
#   devenv up                       kernoid, PostgreSQL and Garage on this machine, to try kernoid out or to work on
#                                   something that talks to it (plain HTTP on localhost:8080)
#   devenv machines deploy server   the NixOS server of machines.server (server.nix), through kernoid's NixOS module
#
# Secrets of the local one are generated into .devenv/state/kernoid/secrets.env the first time; those of the server
# never pass through here (server.nix).
{
  pkgs,
  lib,
  config,
  inputs,
  ...
}:
let
  kernoid = inputs.kernoid.packages.${pkgs.stdenv.system}.kernoid;
  state = "${config.env.DEVENV_STATE}/kernoid";
  secrets = "${state}/secrets.env";
in
{
  packages = [ kernoid ];

  services.postgres = {
    enable = true;
    package = pkgs.postgresql_18;
    # The owner of the schema runs `kernoid migrate`; kernoid serves as kernoid_app (docs: Operations). Locally both
    # log in over the socket without a password.
    initialDatabases = [
      {
        name = "kernoid";
        user = "kernoid_owner";
      }
    ];
    initialScript = ''
      CREATE ROLE kernoid_app LOGIN;
      REVOKE ALL ON DATABASE kernoid FROM PUBLIC;
      GRANT CONNECT ON DATABASE kernoid TO kernoid_app;
    '';
  };

  services.garage = {
    enable = true;
    buckets = [ "kernoid" ];
    # kernoid's key, imported once with the values of secrets.env.
    afterStart = ''
      set -a; . ${lib.escapeShellArg secrets}; set +a
      $GARAGE key info kernoid >/dev/null 2>&1 \
        || $GARAGE key import --yes -n kernoid "$KERNOID__BLOB__ACCESS_KEY_ID" "$KERNOID__BLOB__SECRET_ACCESS_KEY"
      $GARAGE bucket allow --read --write --owner kernoid --key kernoid
    '';
  };

  env = {
    KERNOID__DATABASE__URL = "postgres://kernoid_app@localhost/kernoid?host=${config.env.PGHOST}&port=${toString config.env.PGPORT}";
    KERNOID__DATABASE__MIGRATE_URL = "postgres://kernoid_owner@localhost/kernoid?host=${config.env.PGHOST}&port=${toString config.env.PGPORT}";
    KERNOID__BLOB__KIND = "s3";
    KERNOID__BLOB__ENDPOINT = config.env.GARAGE_S3_ENDPOINT;
    KERNOID__BLOB__REGION = config.services.garage.region;
    KERNOID__BLOB__BUCKET = "kernoid";
    KERNOID__BLOB__ALLOW_HTTP = "true";
    KERNOID__HTTP__LISTEN = "127.0.0.1:8080";
    KERNOID__HTTP__PUBLIC_SCHEME = "http";
    KERNOID__HTTP__PUBLIC_PORT = "8080";
    KERNOID_SECRETS = secrets;
  };

  # The main key and the S3 key, made once – keep KERNOID__ENCRYPTION__MAIN_KEY to keep what is stored.
  tasks."kernoid:secrets" = {
    exec = ''
      mkdir -p ${lib.escapeShellArg state}
      if [ ! -f ${lib.escapeShellArg secrets} ]; then
        umask 077
        {
          echo "KERNOID__ENCRYPTION__MAIN_KEY=$(${lib.getExe pkgs.openssl} rand -hex 32)"
          echo "KERNOID__BLOB__ACCESS_KEY_ID=GK$(${lib.getExe pkgs.openssl} rand -hex 12)"
          echo "KERNOID__BLOB__SECRET_ACCESS_KEY=$(${lib.getExe pkgs.openssl} rand -hex 32)"
        } > ${lib.escapeShellArg secrets}
      fi
    '';
    before = [
      "devenv:processes:garage"
      "devenv:enterShell"
    ];
  };

  # `kernoid` in the shell reads the secrets as the service does.
  scripts.kernoid.exec = ''
    set -a; . "$KERNOID_SECRETS"; set +a
    exec ${lib.getExe kernoid} "$@"
  '';

  processes.kernoid = {
    exec = ''
      set -a; . "$KERNOID_SECRETS"; set +a
      ${lib.getExe kernoid} migrate
      unset KERNOID__DATABASE__MIGRATE_URL
      exec ${lib.getExe kernoid} serve
    '';
    after = [
      "devenv:processes:postgres"
      "devenv:processes:garage"
    ];
    ready.http.get = {
      port = 8080;
      path = "/readyz";
    };
  };

  enterShell = ''
    echo "kernoid: \`devenv up\`, then e.g. \`kernoid bootstrap --host login.kernoid.localhost --domain firma.example --administrator alice@firma.example\`"
    echo "and open http://login.kernoid.localhost:8080/ (docs: Getting started)."
  '';

  # A NixOS server with kernoid (server.nix). `devenv machines install server` sets up a fresh one (it erases the
  # disk, see README.md), `devenv machines deploy server` updates it, with a rollback if kernoid does not come up.
  machines.server = {
    system = "x86_64-linux";
    target.host = "root@server.example.org";
    nixos = ./server.nix;
    # Runs on the server as root – its own tools, not this machine's.
    deploy.healthCheck = ''
      /run/current-system/sw/bin/systemctl is-active --quiet kernoid.service
      /run/current-system/sw/bin/curl -sf http://127.0.0.1:8080/readyz
    '';
  };
}
