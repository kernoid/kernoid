# SPDX-License-Identifier: AGPL-3.0-or-later
# services.kernoid: kernoid on NixOS – the same parts as deploy/compose, as systemd units. Also what a devenv machine
# imports (deploy/devenv). Options are documented in docs/nixos.md.
#
# Units:
#   kernoid-setup-database  creates the roles kernoid_owner and kernoid_app and the database (database.createLocally)
#   kernoid-setup-garage    gives the local Garage a layout, kernoid's key and bucket (blob.garage.enable)
#   kernoid-migrate         `kernoid migrate` as the owner, before every start of kernoid
#   kernoid                 `kernoid serve`
#   kernoid-bootstrap       `kernoid bootstrap`: the first instance, tenant and administrator (bootstrap.*)
# and those of the backup (backup.nix).
#
# PostgreSQL is reached over its socket with peer authentication: the system user kernoid may log in only as kernoid_app,
# kernoid-migrate as kernoid_owner and, for what the migration does to the data, as kernoid_app – the separation of
# deploy/compose, without passwords.
# Secrets (encryption.main_key, the S3 keys …) never go into the Nix store: they come from environmentFiles as
# KERNOID__… variables, passed to the units as systemd credentials, so the files may stay root-only (sops-nix, agenix).
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.services.kernoid;
  toml = pkgs.formats.toml { };
  # Tables left empty by values that are off (`mail.tls` without a certificate) are left out: kernoid would read an
  # empty table as one that is set.
  # Keys the module declares are null when unset: left out, and tables left empty with them.
  withoutEmptyTables =
    attrs:
    lib.filterAttrs (_: v: v != { } && v != null) (
      lib.mapAttrs (_: v: if lib.isAttrs v then withoutEmptyTables v else v) attrs
    );
  # A key of kernoid's configuration the module sets itself, null when it does not.
  optional =
    type: description:
    lib.mkOption {
      type = lib.types.nullOr type;
      default = null;
      inherit description;
    };
  configFile = toml.generate "kernoid.toml" (withoutEmptyTables cfg.settings);
  socket = "/run/postgresql";
  garageCfg = config.services.garage;

  # Reads environment files as systemd does: `KEY=value` lines, taken as they are. A value is never run or expanded – a
  # password may have any character –; quotes around the whole of it are left out.
  readEnvironment = ''
    read_environment() {
      while read -r line || [ -n "$line" ]; do
        case "$line" in "" | "#"* | ";"*) continue ;; esac
        line="''${line#export }"
        name="''${line%%=*}"
        value="''${line#*=}"
        case "$name" in
          "" | [0-9]* | *[!A-Za-z0-9_]* | "$line")
            echo "environmentFiles: a line that is not KEY=value" >&2
            exit 1
            ;;
        esac
        case "$value" in
          \"*\") value="''${value#\"}" value="''${value%\"}" ;;
          "'"*"'") value="''${value#\'}" value="''${value%\'}" ;;
        esac
        export "$name=$value"
      done < "$1"
    }
  '';

  # Reads the credentials (the environment files) into the environment, then runs kernoid.
  withSecrets = pkgs.writeShellScript "kernoid-with-secrets" ''
    set -eu
    ${readEnvironment}
    if [ -n "''${CREDENTIALS_DIRECTORY:-}" ]; then
      for file in "$CREDENTIALS_DIRECTORY"/env-*; do
        [ -e "$file" ] || continue
        read_environment "$file"
      done
    fi
    exec ${lib.getExe cfg.package} "$@"
  '';

  credentials = lib.imap0 (i: file: "env-${toString i}:${file}") cfg.environmentFiles;

  # The port of "host:port" or "[v6]:port".
  portOf = address: lib.toInt (lib.last (lib.splitString ":" address));
  # Every address kernoid listens on, with kernoid's defaults (docs/configuration.md) for a table that is set.
  listenersOf =
    table: defaults:
    lib.optionals (cfg.settings ? ${table}) (
      lib.filter (a: a != null) (
        lib.mapAttrsToList (key: default: cfg.settings.${table}.${key} or default) defaults
      )
    );
  listeners = [
    cfg.settings.http.listen
  ]
  # The CA's requests, with [http.acme].
  ++ lib.optional ((cfg.settings.http.acme or null) != null) (
    cfg.settings.http.acme.http_listen or "0.0.0.0:80"
  )
  ++ listenersOf "smtp" {
    listen = "0.0.0.0:25";
    submission_listen = "0.0.0.0:587";
    submissions_listen = "0.0.0.0:465";
  }
  ++ listenersOf "imap" {
    listen = "0.0.0.0:143";
    tls_listen = "0.0.0.0:993";
    pop3_listen = null;
    pop3_tls_listen = null;
  }
  ++ listenersOf "ldap" {
    listen = "0.0.0.0:389";
    tls_listen = "0.0.0.0:636";
  };
  # Metrics are for whoever scrapes them, not for everyone: no port is opened for them.
  metrics = lib.optional (
    cfg.settings.http.metrics_listen or null != null
  ) cfg.settings.http.metrics_listen;
  privilegedPorts = lib.any (a: portOf a < 1024) (listeners ++ metrics);

  # Settings that are secrets: in `settings` they would be in the Nix store, which everyone on the host reads.
  secrets = [
    "encryption.main_key"
    "encryption.previous_main_keys"
    "blob.access_key_id"
    "blob.secret_access_key"
    "smtp.relay.password"
    "mail.notification_relay.password"
    "modules.jitsi.app_secret"
  ];
  isSet = key: lib.attrByPath (lib.splitString "." key) null cfg.settings != null;
  variableOf = key: "KERNOID__${lib.toUpper (lib.replaceStrings [ "." ] [ "__" ] key)}";
  withPassword = url: url != null && builtins.match "[^/]*://[^/@]*:[^/@]+@.*" url != null;

  # Objects as files: the units may write there. The files are for one user alone, kernoid's – the migration, which logs in
  # to PostgreSQL as another, reads them all the same and gives away what it wrote: the lists of who was erased.
  folder = if cfg.settings.blob.kind == "folder" then cfg.settings.blob.path else null;
  inFolder = lib.optionalAttrs (folder != null) { ReadWritePaths = [ folder ]; };
  giveBack = pkgs.writeShellScript "kernoid-give-back" ''
    lists=${lib.escapeShellArg "${toString folder}/privacy"}
    if [ -e "$lists" ]; then
      exec ${pkgs.coreutils}/bin/chown -hR --from=kernoid-migrate kernoid:kernoid "$lists"
    fi
  '';

  hardening = {
    NoNewPrivileges = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    ProtectClock = true;
    ProtectHostname = true;
    ProtectProc = "invisible";
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictAddressFamilies = [
      "AF_UNIX"
      "AF_INET"
      "AF_INET6"
    ];
    SystemCallArchitectures = "native";
    SystemCallFilter = [
      "@system-service"
      "~@privileged"
    ];
    UMask = "0077";
  };

  certificate = lib.optionalAttrs (cfg.mailCertificate.useACMEHost != null) (
    let
      directory = config.security.acme.certs.${cfg.mailCertificate.useACMEHost}.directory;
    in
    {
      certificate = "${directory}/fullchain.pem";
      key = "${directory}/key.pem";
    }
  );
in
{
  imports = [ ./backup.nix ];

  options.services.kernoid = {
    enable = lib.mkEnableOption "kernoid, one core for mail, identity and files – and everything built on it";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The kernoid package; the flake's module sets its own.";
    };

    settings = lib.mkOption {
      description = ''
        kernoid's configuration (docs/configuration.md), written to a TOML file. No secrets here – they would land in
        the Nix store; put them into `environmentFiles` as `KERNOID__…` variables.
      '';
      default = { };
      type = lib.types.submodule {
        freeformType = toml.type;
        options = {
          roles = lib.mkOption {
            type = lib.types.listOf (
              lib.types.enum [
                "all"
                "api"
                "worker"
                "smtp"
                "imap"
                "ldap"
              ]
            );
            default = [ "all" ];
            description = "What this process does.";
          };
          http.listen = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1:8080";
            description = "Where the HTTP API, login UI and web app listen – behind a reverse proxy by default.";
          };
          http.trusted_proxies = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [
              "127.0.0.1/32"
              "::1/128"
            ];
            description = "Networks (CIDR) whose forwarded headers are believed: the reverse proxy on this host. It sets X-Forwarded-* – or Forwarded, with `http.forwarded_headers = \"forwarded\"`.";
          };
          # Declared, not freeform: values the module sets depend on other options, and the freeform type would
          # have to evaluate those conditions just to know which keys a table has.
          database.url = optional lib.types.str "Connection URL of the runtime role; set by `database.createLocally`.";
          database.migrate_url = optional lib.types.str "Connection URL of the schema's owner; set by `database.createLocally`.";
          blob.endpoint = optional lib.types.str "S3 endpoint; set by `blob.garage.enable`.";
          blob.region = optional lib.types.str "S3 region; set by `blob.garage.enable`.";
          blob.bucket = optional lib.types.str "S3 bucket; set by `blob.garage.enable`.";
          blob.allow_http = optional lib.types.bool "An endpoint over plain HTTP; set by `blob.garage.enable`.";
          blob.path = optional lib.types.str "With `blob.kind = \"folder\"`: the directory, an absolute path; `/var/lib/kernoid/objects` unless set.";
          mail.tls.certificate = optional lib.types.str "PEM file; set by `mailCertificate.useACMEHost`.";
          mail.tls.key = optional lib.types.str "PEM file; set by `mailCertificate.useACMEHost`.";
          blob.kind = lib.mkOption {
            type = lib.types.enum [
              "s3"
              "folder"
              "database"
              "memory"
            ];
            default = "s3";
            description = "Object storage; `folder` keeps the objects as files on this host, `database` (PostgreSQL) only with mail and files off: identity alone, or with the relay.";
          };
        };
      };
    };

    environmentFiles = lib.mkOption {
      type = lib.types.listOf lib.types.path;
      default = [ ];
      example = [ "/run/secrets/kernoid.env" ];
      description = ''
        Files of `KEY=value` lines read before kernoid starts, for the secrets: at least
        `KERNOID__ENCRYPTION__MAIN_KEY` (64 hex characters; keep a copy apart from the server), with S3 also
        `KERNOID__BLOB__ACCESS_KEY_ID` and `KERNOID__BLOB__SECRET_ACCESS_KEY` – with the local Garage
        (`blob.garage.enable`) an access key id `GK` + 24 hex and a secret of 64 hex. Read by systemd as root: they
        may belong to root alone. Garage's own `GARAGE_RPC_SECRET` goes into a file of its own
        (`services.garage.environmentFile`), so that Garage never sees kernoid's main key.
      '';
    };

    database.createLocally = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Run PostgreSQL on this host (services.postgresql) with the database `kernoid`, its owner `kernoid_owner`
        and the runtime role `kernoid_app`, reached over the socket without passwords. Off: set `database.url`
        and `database.migrate_url` yourself (passwords in `environmentFiles`).
      '';
    };

    blob.garage.enable = lib.mkOption {
      type = lib.types.bool;
      default = cfg.settings.blob.kind == "s3";
      defaultText = lib.literalExpression ''settings.blob.kind == "s3"'';
      description = ''
        Run Garage on this host (services.garage, one node) as kernoid's S3 storage, with a bucket `kernoid` and
        the key from `environmentFiles`. Off: point `settings.blob` at other S3 storage.
      '';
    };

    blob.garage.capacity = lib.mkOption {
      type = lib.types.str;
      default = "100G";
      description = "The capacity the single Garage node announces.";
    };

    mailCertificate.useACMEHost = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "mail.example.org";
      description = ''
        Use this certificate of security.acme for SMTP submission, IMAP and LDAP (`mail.tls`); kernoid reads it
        again within a minute of a renewal. Without it, kernoid takes its own ACME certificates or `http.tls`.
      '';
    };

    bootstrap = lib.mkOption {
      default = null;
      description = ''
        The first instance, tenant and administrator, made once in an empty installation (`kernoid bootstrap`); what
        is there already is not changed. The administrator's one-time link and the service account's secret are written
        to `/var/lib/kernoid/bootstrap`, readable by root and kernoid's user only.
      '';
      type = lib.types.nullOr (
        lib.types.submodule {
          options = {
            host = lib.mkOption {
              type = lib.types.str;
              example = "login.example.org";
              description = "The host the instance is reached under.";
            };
            domain = lib.mkOption {
              type = lib.types.str;
              example = "example.org";
              description = "The tenant's mail domain; it counts as proven.";
            };
            administrator = lib.mkOption {
              type = lib.types.str;
              example = "alice@example.org";
              description = "The first administrator's address, on `domain`.";
            };
            instanceName = optional lib.types.str "The instance's name; its host unless set.";
            tenantName = optional lib.types.str "The tenant's name; its domain unless set.";
            administratorName = optional lib.types.str "The administrator's name; the part of the address before the @ unless set.";
            serviceAccount = optional lib.types.str "The name of a service account that administers the instance, with a secret that is good for a year; none unless set.";
          };
        }
      );
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the ports of every listener in `settings` that is not on a loopback address.";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = cfg.environmentFiles != [ ];
            message = "services.kernoid.environmentFiles: kernoid needs at least KERNOID__ENCRYPTION__MAIN_KEY.";
          }
          {
            assertion = folder == null || lib.hasPrefix "/" folder;
            message = "services.kernoid.settings.blob.path: an absolute path.";
          }
        ]
        ++ map (key: {
          assertion = !isSet key;
          message = "services.kernoid.settings.${key} would land in the Nix store: put it into environmentFiles as ${variableOf key}.";
        }) secrets
        ++
          map
            (key: {
              assertion = !withPassword cfg.settings.database.${key};
              message = "services.kernoid.settings.database.${key}: its password would land in the Nix store: put the URL into environmentFiles as ${variableOf "database.${key}"}.";
            })
            [
              "url"
              "migrate_url"
            ];

        users.users.kernoid = {
          isSystemUser = true;
          group = "kernoid";
        };
        users.users.kernoid-migrate = {
          isSystemUser = true;
          group = "kernoid";
        };
        users.groups.kernoid = { };

        services.kernoid.settings = {
          database.url = lib.mkIf cfg.database.createLocally "postgres://kernoid_app@localhost/kernoid?host=${socket}";
          database.migrate_url = lib.mkIf cfg.database.createLocally "postgres://kernoid_owner@localhost/kernoid?host=${socket}";
          blob.endpoint = lib.mkIf cfg.blob.garage.enable "http://127.0.0.1:3900";
          blob.region = lib.mkIf cfg.blob.garage.enable "garage";
          blob.bucket = lib.mkIf cfg.blob.garage.enable "kernoid";
          blob.allow_http = lib.mkIf cfg.blob.garage.enable true;
          blob.path = lib.mkIf (cfg.settings.blob.kind == "folder") (
            lib.mkDefault "/var/lib/kernoid/objects"
          );
          mail.tls.certificate = lib.mkIf (certificate != { }) certificate.certificate;
          mail.tls.key = lib.mkIf (certificate != { }) certificate.key;
        };

        # The CLI as the runtime user, with the configuration and the secrets of the service:
        # `kernoid-admin instance list`, `kernoid-admin account password <id>` (reads standard input).
        environment.systemPackages = [
          (pkgs.writeShellScriptBin "kernoid-admin" ''
            exec ${config.systemd.package}/bin/systemd-run --quiet --pipe --wait --collect \
              --uid=kernoid --gid=kernoid \
              ${lib.concatMapStringsSep " " (c: "-p LoadCredential=${c}") credentials} \
              -E KERNOID_CONFIG=${configFile} \
              ${withSecrets} "$@"
          '')
          # The same as the owner of the database, for the commands that need it: `kernoid-owner keys rewrap`,
          # `kernoid-owner privacy bring-back <id>`.
          (pkgs.writeShellScriptBin "kernoid-owner" ''
            exec ${config.systemd.package}/bin/systemd-run --quiet --pipe --wait --collect \
              --uid=kernoid-migrate --gid=kernoid \
              ${
                lib.optionalString (
                  folder != null
                ) "-p AmbientCapabilities=CAP_DAC_OVERRIDE -p ExecStopPost=+${giveBack}"
              } \
              ${lib.concatMapStringsSep " " (c: "-p LoadCredential=${c}") credentials} \
              -E KERNOID_CONFIG=${configFile} \
              ${withSecrets} "$@"
          '')
        ];

        systemd.services.kernoid-migrate = {
          description = "kernoid: bring the database schema up to date";
          requiredBy = [ "kernoid.service" ];
          before = [ "kernoid.service" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          environment.KERNOID_CONFIG = configFile;
          unitConfig = lib.optionalAttrs (folder != null) { RequiresMountsFor = folder; };
          serviceConfig =
            hardening
            // inFolder
            // {
              Type = "oneshot";
              RemainAfterExit = false;
              User = "kernoid-migrate";
              Group = "kernoid";
              LoadCredential = credentials;
              ExecStart = "${withSecrets} migrate";
            }
            // lib.optionalAttrs (folder != null) {
              AmbientCapabilities = [ "CAP_DAC_OVERRIDE" ];
              CapabilityBoundingSet = [ "CAP_DAC_OVERRIDE" ];
              ExecStartPost = "+${giveBack}";
            };
        };

        # There before the migration looks into it, which runs first and as another user.
        systemd.tmpfiles.rules = lib.optionals (folder != null) [
          "d /var/lib/kernoid 0755 kernoid kernoid -"
          "d ${folder} 0700 kernoid kernoid -"
          "d ${folder}/.unfinished 0700 kernoid kernoid -"
        ];

        systemd.services.kernoid = {
          description = "kernoid";
          wantedBy = [ "multi-user.target" ];
          after = [ "network-online.target" ];
          wants = [ "network-online.target" ];
          restartTriggers = [ configFile ];
          environment.KERNOID_CONFIG = configFile;
          unitConfig = lib.optionalAttrs (folder != null) { RequiresMountsFor = folder; };
          serviceConfig =
            hardening
            // inFolder
            // {
              Type = "exec";
              User = "kernoid";
              Group = "kernoid";
              LoadCredential = credentials;
              ExecStart = "${withSecrets} serve";
              Restart = "on-failure";
              RestartSec = 5;
              StateDirectory = "kernoid";
              AmbientCapabilities = lib.optional privilegedPorts "CAP_NET_BIND_SERVICE";
              CapabilityBoundingSet = lib.optional privilegedPorts "CAP_NET_BIND_SERVICE";
              # The certificate of security.acme belongs to its group.
              SupplementaryGroups = lib.optional (
                cfg.mailCertificate.useACMEHost != null
              ) config.security.acme.certs.${cfg.mailCertificate.useACMEHost}.group;
            };
        };

        networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall (
          map portOf (
            lib.filter (
              a: !(lib.hasPrefix "127." a || lib.hasPrefix "[::1]" a || lib.hasPrefix "localhost" a)
            ) listeners
          )
        );
      }

      (lib.mkIf (cfg.bootstrap != null) {
        systemd.services.kernoid-bootstrap = {
          description = "kernoid: set up the first instance";
          wantedBy = [ "kernoid.service" ];
          after = [ "kernoid-migrate.service" ];
          requires = [ "kernoid-migrate.service" ];
          environment.KERNOID_CONFIG = configFile;
          serviceConfig =
            hardening
            // inFolder
            // {
              Type = "oneshot";
              User = "kernoid";
              Group = "kernoid";
              LoadCredential = credentials;
              StateDirectory = "kernoid";
              ExecStart = utils.escapeSystemdExecArgs (
                [
                  withSecrets
                  "bootstrap"
                  "--output=/var/lib/kernoid/bootstrap"
                ]
                # In one argument: a value that begins with a dash stays a value.
                ++ lib.mapAttrsToList (name: value: "--${name}=${value}") (
                  lib.filterAttrs (_: value: value != null) {
                    inherit (cfg.bootstrap) host domain administrator;
                    instance-name = cfg.bootstrap.instanceName;
                    tenant-name = cfg.bootstrap.tenantName;
                    administrator-name = cfg.bootstrap.administratorName;
                    service-account = cfg.bootstrap.serviceAccount;
                  }
                )
              );
            };
        };
      })

      (lib.mkIf cfg.database.createLocally {
        services.postgresql = {
          enable = true;
          # The version NixOS picks for system.stateVersion; Compose and CI run 18.
          identMap = ''
            kernoid kernoid kernoid_app
            kernoid kernoid-migrate kernoid_owner
            kernoid kernoid-migrate kernoid_app
          '';
          # Before NixOS' own rules (peer for everyone under their own name).
          authentication = lib.mkBefore ''
            local kernoid kernoid_app,kernoid_owner peer map=kernoid
          '';
          ensureUsers = [
            { name = "kernoid_owner"; }
            { name = "kernoid_app"; }
          ];
        };

        # The database belongs to kernoid_owner, which ensureDatabases cannot say; the rest as in
        # deploy/compose/postgres-init.sh. `kernoid migrate` grants kernoid_app its rights.
        systemd.services.kernoid-setup-database = {
          description = "kernoid: create the database";
          requiredBy = [ "kernoid-migrate.service" ];
          before = [ "kernoid-migrate.service" ];
          after = [
            "postgresql.service"
            "postgresql-setup.service"
          ];
          requires = [ "postgresql.service" ];
          path = [ config.services.postgresql.package ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            User = "postgres";
          };
          script = ''
            psql -v ON_ERROR_STOP=1 -d postgres <<'SQL'
            SELECT 'CREATE DATABASE kernoid OWNER kernoid_owner'
              WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'kernoid') \gexec
            REVOKE ALL ON DATABASE kernoid FROM PUBLIC;
            GRANT CONNECT ON DATABASE kernoid TO kernoid_app;
            SQL
          '';
        };
        systemd.services.kernoid-migrate = {
          after = [ "kernoid-setup-database.service" ];
          requires = [ "kernoid-setup-database.service" ];
        };
        systemd.services.kernoid = {
          after = [ "postgresql.service" ];
          requires = [ "postgresql.service" ];
        };
      })

      # Each option conditional on its own: a whole block under `mkIf blob.garage.enable` could define
      # `services.kernoid.settings` as far as the module system knows, and that option's default reads `settings`.
      (
        let
          garage = lib.mkIf cfg.blob.garage.enable;
        in
        {
          services.garage = garage {
            enable = true;
            package = lib.mkDefault pkgs.garage_2;
            settings = {
              replication_factor = lib.mkDefault 1;
              db_engine = lib.mkDefault "lmdb";
              rpc_bind_addr = lib.mkDefault "127.0.0.1:3901";
              rpc_public_addr = lib.mkDefault "127.0.0.1:3901";
              s3_api = {
                s3_region = "garage";
                api_bind_addr = lib.mkDefault "127.0.0.1:3900";
              };
            };
          };

          assertions = garage [
            {
              assertion = garageCfg.environmentFile != null || garageCfg.settings ? rpc_secret_file;
              message = "services.kernoid.blob.garage: set services.garage.environmentFile (GARAGE_RPC_SECRET=<64 hex>).";
            }
          ];

          # One node: give it a layout, import kernoid's key, create and allow the bucket – each only once.
          systemd.services.kernoid-setup-garage = garage {
            description = "kernoid: prepare the local Garage";
            # The migration reads there who was erased, before kernoid starts.
            requiredBy = [
              "kernoid-migrate.service"
              "kernoid.service"
            ];
            before = [
              "kernoid-migrate.service"
              "kernoid.service"
            ];
            after = [ "garage.service" ];
            requires = [ "garage.service" ];
            path = [
              garageCfg.package
              pkgs.gnugrep
              pkgs.coreutils
            ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              LoadCredential = credentials;
              # The CLI talks to the node with the RPC secret.
              EnvironmentFile = lib.optional (garageCfg.environmentFile != null) garageCfg.environmentFile;
            };
            script = ''
              set -eu
              ${readEnvironment}
              for file in "$CREDENTIALS_DIRECTORY"/env-*; do read_environment "$file"; done
              : "''${KERNOID__BLOB__ACCESS_KEY_ID:?missing in services.kernoid.environmentFiles}"
              : "''${KERNOID__BLOB__SECRET_ACCESS_KEY:?missing in services.kernoid.environmentFiles}"
              until garage status >/dev/null 2>&1; do sleep 1; done
              if garage status | grep -q 'NO ROLE ASSIGNED'; then
                garage layout assign -z local -c ${lib.escapeShellArg cfg.blob.garage.capacity} "$(garage node id -q | cut -d@ -f1)"
                garage layout apply --version 1
              fi
              garage key info kernoid >/dev/null 2>&1 \
                || garage key import --yes -n kernoid "$KERNOID__BLOB__ACCESS_KEY_ID" "$KERNOID__BLOB__SECRET_ACCESS_KEY"
              garage bucket info kernoid >/dev/null 2>&1 || garage bucket create kernoid
              garage bucket allow --read --write --owner kernoid --key kernoid
            '';
          };
        }
      )
    ]
  );
}
