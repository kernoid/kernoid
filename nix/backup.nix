# SPDX-License-Identifier: AGPL-3.0-or-later
# services.kernoid.backup: the three parts of a backup (docs/operations.md, "Backups") on a machine that runs PostgreSQL itself
# and keeps the objects in a folder. Options are documented in docs/nixos.md.
#
# Units:
#   kernoid-backup                every night: the database, then the objects, in one folder on this machine
#   restic-backups-kernoid        after it: that folder, encrypted, to another machine (backup.elsewhere)
#   restic-backups-kernoid-key    after it: the files with the main key, to a place of their own (backup.key)
# and the command kernoid-restore, the way back.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.kernoid;
  inherit (cfg) backup;
  inherit (lib) mkOption types;
  to = toString backup.to;
  folder = if cfg.settings.blob.kind == "folder" then toString cfg.settings.blob.path else null;
  postgresql = config.services.postgresql.package;

  # Somewhere restic brings something, encrypted here first.
  place = what: {
    repository = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "rest:https://backup.example.org/kernoid";
      description = "Where restic brings ${what}: another machine. Made there if it is missing.";
    };
    passwordFile = mkOption {
      type = types.nullOr types.externalPath;
      default = null;
      example = "/var/lib/secrets/restic";
      description = "The file with the password it is encrypted with; it may belong to root alone. Keep it elsewhere, too: without it nothing can be read.";
    };
    environmentFile = mkOption {
      type = types.nullOr types.externalPath;
      default = null;
      description = "A file with what restic needs to log in there, such as RESTIC_REST_USERNAME and RESTIC_REST_PASSWORD.";
    };
  };

  # The other machine may be busy with the copies just then, such as deleting old ones: wait for it.
  wait = "--retry-lock=30m";
  restic = from: {
    inherit (from) repository passwordFile environmentFile;
    initialize = true;
    extraBackupArgs = [ wait ];
    checkOpts = [ wait ];
    runCheck = true;
    # After each backup, not at a time of its own.
    timerConfig = null;
  };

  # Where kernoid keeps who was erased (docs/operations.md); a folder writes the end of the name in its own way.
  list = "tenants/*/privacy/erased-subjects*";

  # PostgreSQL's superuser, over the socket.
  asPostgres = ''
    as_postgres() { setpriv --reuid=postgres --regid=postgres --init-groups "$@"; }
  '';
  tools = [
    pkgs.coreutils
    pkgs.gawk
    pkgs.rsync
    pkgs.util-linux
    postgresql
  ];

  make = pkgs.writeShellApplication {
    name = "kernoid-make-backup";
    runtimeInputs = tools;
    text = ''
      umask 077
      cd ${lib.escapeShellArg to}
      ${asPostgres}
      rm -rf .new
      mkdir .new
      ${lib.optionalString (folder != null) ''
        # A file never changes once it has its name, so another name for it is a copy that takes no room; on another file
        # system it is copied. What is deleted meanwhile (24) is no error.
        objects() {
          rsync --archive --exclude=/.unfinished --link-dest=${lib.escapeShellArg folder} \
            ${lib.escapeShellArg "${folder}/"} .new/objects/ || [ $? = 24 ]
        }
        # Before the database, for what is deleted while it is read, and after it, for what is new by then.
        objects
      ''}
      as_postgres pg_dump --format=custom kernoid > .new/kernoid.dump
      ${lib.optionalString (folder != null) "objects"}
      ${lib.getExe cfg.package} --version > .new/version
      sync --file-system .new

      if [ -e latest ]; then
        mv latest "kernoid-$(date --utc --reference=latest/version +%Y%m%dT%H%M%SZ)"
      fi
      mv .new latest
      find . -mindepth 1 -maxdepth 1 -name 'kernoid-*' | sort | head -n -${toString (backup.keep - 1)} | xargs --no-run-if-empty rm -rf
    '';
  };

  restore = pkgs.writeShellApplication {
    name = "kernoid-restore";
    runtimeInputs = tools ++ [ config.systemd.package ];
    text = ''
      from="" yes=""
      for argument in "$@"; do
        case "$argument" in
          --yes) yes=1 ;;
          -*) from="" && break ;;
          *) from="$argument" ;;
        esac
      done
      if [ -z "$from" ]; then
        echo "kernoid-restore [--yes] FOLDER: puts back a backup, such as ${to}/latest" >&2
        exit 2
      fi
      [ "$(id -u)" = 0 ] || { echo "kernoid-restore: only root can do this" >&2; exit 1; }
      from=$(realpath "$from")
      ${asPostgres}
      pg_restore --list "$from/kernoid.dump" > /dev/null
      ${lib.optionalString (
        folder != null
      ) ''[ -d "$from/objects" ] || { echo "$from has no objects" >&2; exit 1; }''}

      echo "This stops kernoid and puts back $(cat "$from/version") of $(date --reference="$from/version")."
      echo "What came in since then is lost, but for who was erased."
      if [ -z "$yes" ]; then
        read -r -p "Go on? Type yes: " answer
        [ "$answer" = yes ] || exit 1
      fi

      sql() { as_postgres psql --quiet --tuples-only --no-align --set=ON_ERROR_STOP=1 --dbname="$1"; }
      is_there() { [ "$(echo "SELECT count(*) FROM pg_database WHERE datname = '$1'" | sql postgres)" = 1 ]; }

      systemctl stop kernoid.service kernoid-bootstrap.service kernoid-backup.service 2> /dev/null || systemctl stop kernoid.service
      systemctl start postgresql.service
      # The roles and an empty database, if this machine is new or lost them since it started.
      systemctl restart kernoid-setup-database.service

      # Who was erased until now, to be erased again. If this was begun before and did not end, from then.
      erased=/var/lib/kernoid-restore/erased.json
      install -d -m 0700 /var/lib/kernoid-restore
      if ! is_there kernoid_before && [ ! -e "$erased" ] \
        && [ "$(echo "SELECT count(*) FROM pg_tables WHERE tablename = 'projection_cursors'" | sql kernoid)" != 0 ]; then
        /run/current-system/sw/bin/kernoid-admin privacy erased-list > "$erased.new"
        mv "$erased.new" "$erased"
      fi
      if [ ! -s "$erased" ]${
        lib.optionalString (folder != null) " && ! ls ${lib.escapeShellArg folder}/${list} > /dev/null 2>&1"
      }; then
        echo "No database from before is here to tell who was erased since the backup. Whoever was has to be erased again."
      fi

      # The database there is stays, under another name, until everything is back.
      sql postgres <<'SQL'
      DROP DATABASE IF EXISTS kernoid_restored WITH (FORCE);
      CREATE DATABASE kernoid_restored OWNER kernoid_owner;
      REVOKE ALL ON DATABASE kernoid_restored FROM PUBLIC;
      GRANT CONNECT ON DATABASE kernoid_restored TO kernoid_app;
      SQL
      as_postgres pg_restore --dbname=kernoid_restored --exit-on-error < "$from/kernoid.dump"
      ${lib.optionalString (folder != null) ''
        # Beside what is there: objects the database does not know do no harm. The list of who was erased is the one file that
        # changes; one that is there is newer.
        back() { rsync --archive --chown=kernoid:kernoid --link-dest="$from/objects" "$@" "$from/objects/" ${lib.escapeShellArg "${folder}/"}; }
        back --exclude='/${list}'
        back --ignore-existing
      ''}
      if is_there kernoid_before; then
        echo 'DROP DATABASE IF EXISTS kernoid WITH (FORCE)' | sql postgres
      else
        # Nobody may be connected.
        echo "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'kernoid'" | sql postgres > /dev/null
        echo 'ALTER DATABASE kernoid RENAME TO kernoid_before' | sql postgres
      fi
      echo 'ALTER DATABASE kernoid_restored RENAME TO kernoid' | sql postgres
      trap 'echo "Not finished; kernoid is stopped. The database from before is still there, as kernoid_before. Run this again once the cause is gone." >&2' EXIT

      if [ -s "$erased" ]; then
        /run/current-system/sw/bin/kernoid-owner privacy put-back-erased-list < "$erased"
      fi
      /run/current-system/sw/bin/kernoid-owner migrate
      keys=$(/run/current-system/sw/bin/kernoid-owner keys status)
      echo "$keys"
      if echo "$keys" | awk '$NF ~ /^[0-9]+$/ && $NF > 0 { found = 1 } END { exit !found }'; then
        echo "The main key here is not the one of this backup: some of it cannot be opened." >&2
        exit 1
      fi
      systemctl start kernoid.service
      trap - EXIT
      echo 'DROP DATABASE IF EXISTS kernoid_before WITH (FORCE)' | sql postgres
      rm -rf /var/lib/kernoid-restore
      echo "kernoid runs again, with the backup."
    '';
  };
in
{
  options.services.kernoid.backup = {
    enable = lib.mkEnableOption "a backup of the database and the objects every night";
    to = mkOption {
      type = types.externalPath;
      default = "/var/backup/kernoid";
      description = "The folder of the backups on this machine. On the file system of `settings.blob.path` the objects take no room twice.";
    };
    keep = mkOption {
      type = types.ints.positive;
      default = 7;
      description = "How many of the newest backups stay on this machine.";
    };
    startAt = mkOption {
      type = types.str;
      default = "02:45";
      description = "When, as systemd.time(7) writes it.";
    };
    onFailure = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "tell-me@%n.service" ];
      description = "Units of systemd to start when a backup or a copy of it fails, such as one that sends a message.";
    };
    elsewhere = place "each new backup" // {
      forget = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "--keep-daily 14" ];
        description = ''
          What stays there, as `restic forget` takes it; empty, everything. Better the other machine does this and lets this
          one only add: who breaks in here cannot delete the backups then.
        '';
      };
    };
    key = place "the `environmentFiles`, with the main key, apart from the rest";
  };

  config = lib.mkIf (cfg.enable && backup.enable) {
    assertions = [
      {
        assertion = cfg.database.createLocally;
        message = "services.kernoid.backup: the database is not on this machine (database.createLocally); back it up where it is.";
      }
      {
        assertion = cfg.settings.blob.kind != "s3";
        message = "services.kernoid.backup: the objects are in S3 and would be missing; use settings.blob.kind = \"folder\", or back up database and bucket yourself.";
      }
      {
        assertion = backup.elsewhere.repository != null -> backup.elsewhere.passwordFile != null;
        message = "services.kernoid.backup.elsewhere needs a passwordFile.";
      }
      {
        assertion = backup.key.repository != null -> backup.key.passwordFile != null;
        message = "services.kernoid.backup.key needs a passwordFile.";
      }
      {
        assertion =
          backup.key.repository != null
          ->
            backup.key.repository != backup.elsewhere.repository
            && backup.key.passwordFile != backup.elsewhere.passwordFile;
        message = "services.kernoid.backup.key: the main key never lies with what it opens; give it another repository and another password.";
      }
    ];

    environment.systemPackages = [ restore ];

    systemd.tmpfiles.settings.kernoid-backup.${to}.d = {
      user = "root";
      group = "root";
      mode = "0700";
    };

    systemd.services.kernoid-backup = {
      description = "kernoid: back up the database and the objects";
      startAt = backup.startAt;
      after = [
        "postgresql.service"
        "kernoid-setup-database.service"
      ];
      requires = [ "postgresql.service" ];
      onSuccess =
        lib.optional (backup.elsewhere.repository != null) "restic-backups-kernoid.service"
        ++ lib.optional (backup.key.repository != null) "restic-backups-kernoid-key.service";
      inherit (backup) onFailure;
      unitConfig.RequiresMountsFor = [ to ] ++ lib.optional (folder != null) folder;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = lib.getExe make;
        Nice = 10;
        IOSchedulingClass = "idle";
        # Not "strict" with ReadWritePaths: each of these is a mount of its own then, and no file has names in two of them.
        ProtectSystem = "full";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        PrivateNetwork = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        LockPersonality = true;
        NoNewPrivileges = true;
        SystemCallArchitectures = "native";
        # Reads kernoid's files, keeps their owner, and becomes PostgreSQL's user for the database.
        CapabilityBoundingSet = [
          "CAP_CHOWN"
          "CAP_DAC_OVERRIDE"
          "CAP_FOWNER"
          "CAP_SETGID"
          "CAP_SETUID"
        ];
      };
    };
    systemd.timers.kernoid-backup.timerConfig.Persistent = true;

    services.restic.backups = {
      kernoid = lib.mkIf (backup.elsewhere.repository != null) (
        restic backup.elsewhere
        // {
          paths = [ "${to}/latest" ];
          # A new name for a file counts as a change of it; its content is the same.
          extraBackupArgs = [
            wait
            "--ignore-ctime"
          ];
          pruneOpts = lib.optionals (backup.elsewhere.forget != [ ]) ([ wait ] ++ backup.elsewhere.forget);
        }
      );
      kernoid-key = lib.mkIf (backup.key.repository != null) (
        restic backup.key
        // {
          paths = map toString cfg.environmentFiles;
          # Of a link restic would keep where it leads, not the key.
          backupPrepareCommand = ''
            for file in ${lib.escapeShellArgs (map toString cfg.environmentFiles)}; do
              if [ -L "$file" ] || [ ! -s "$file" ]; then
                echo "$file is a link or empty: the main key would not be in the backup" >&2
                exit 1
              fi
            done
          '';
        }
      );
    };
    systemd.services.restic-backups-kernoid = lib.mkIf (backup.elsewhere.repository != null) {
      inherit (backup) onFailure;
    };
    systemd.services.restic-backups-kernoid-key = lib.mkIf (backup.key.repository != null) {
      inherit (backup) onFailure;
    };
  };
}
