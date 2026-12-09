# SPDX-License-Identifier: AGPL-3.0-or-later
{
  description = "kernoid — one core for email, identity and storage";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs { inherit system; };
          }
        );
    in
    {
      packages = forAllSystems (
        { pkgs, ... }:
        let
          inherit (pkgs) lib;

          kitSrc = lib.fileset.toSource {
            root = ./kit;
            fileset = lib.fileset.unions [
              ./kit/Cargo.toml
              ./kit/Cargo.lock
              ./kit/base
              ./kit/blob
              ./kit/client
              ./kit/crypt
              ./kit/e2e
              ./kit/log
              ./kit/mime
              ./kit/pim
              ./kit/spaces
              ./kit/sync
              ./kit/vault
            ];
          };

          kernoid-wasm = pkgs.stdenv.mkDerivation {
            pname = "kernoid-wasm";
            version = "0.7.0";
            src = kitSrc;

            cargoDeps = pkgs.rustPlatform.importCargoLock {
              lockFile = ./kit/Cargo.lock;
            };

            nativeBuildInputs = [
              pkgs.cargo
              pkgs.rustc
              pkgs.rustPlatform.cargoSetupHook
              pkgs.wasm-bindgen-cli_0_2_129
              pkgs.llvmPackages.clang-unwrapped
              pkgs.llvmPackages.llvm
              pkgs.lld
            ];

            buildPhase = ''
              runHook preBuild

              cargo build \
                --manifest-path e2e/Cargo.toml \
                --locked \
                --release \
                --target wasm32-unknown-unknown \
                --features wasm

              export CC_wasm32_unknown_unknown="${pkgs.llvmPackages.clang-unwrapped}/bin/clang"
              export AR_wasm32_unknown_unknown="${pkgs.llvmPackages.llvm}/bin/llvm-ar"

              cargo build \
                --manifest-path vault/Cargo.toml \
                --locked \
                --release \
                --target wasm32-unknown-unknown \
                --no-default-features \
                --features wasm

              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall

              mkdir -p "$out/e2e" "$out/vault"

              wasm-bindgen \
                --target web \
                --out-dir "$out/e2e" \
                --out-name kernoid_e2e \
                target/wasm32-unknown-unknown/release/kernoid_e2e.wasm

              wasm-bindgen \
                --target web \
                --out-dir "$out/vault" \
                --out-name kernoid_vault \
                target/wasm32-unknown-unknown/release/kernoid_vault.wasm

              runHook postInstall
            '';

            meta = {
              description = "WebAssembly bindings for kernoid-e2e and kernoid-vault";
              license = lib.licenses.mit;
              platforms = lib.platforms.unix;
            };
          };

          webSrc = lib.fileset.toSource {
            root = ./web;
            fileset = ./web;
          };

          kernoid-web = pkgs.stdenv.mkDerivation {
            pname = "kernoid-web";
            version = "0.7.0";
            src = webSrc;

            pnpmDeps = pkgs.fetchPnpmDeps {
              pname = "kernoid-web";
              version = "0.7.0";
              src = webSrc;
              pnpm = pkgs.pnpm_12;
              fetcherVersion = 5;
              hash = "sha256-0sWt1OdsFnZNQ/REB8WW8VwiQ/Mollp3LXj2Rqr1RLs=";
            };

            nativeBuildInputs = [
              pkgs.nodejs_26
              pkgs.pnpm_12
              pkgs.pnpmConfigHook
            ];

            preBuild = ''
              rm -rf e2e/dist vault/dist
              cp -r "${kernoid-wasm}/e2e" e2e/dist
              cp -r "${kernoid-wasm}/vault" vault/dist
              chmod -R u+w e2e/dist vault/dist
            '';

            buildPhase = ''
              runHook preBuild
              pnpm --filter @kernoid/login --filter @kernoid/app run build
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp -r login/dist "$out/login"
              cp -r app/dist "$out/app"
              runHook postInstall
            '';

            meta = {
              description = "kernoid login UI and web application";
              license = lib.licenses.agpl3Plus;
              platforms = lib.platforms.unix;
            };
          };

          kernoid = pkgs.rustPlatform.buildRustPackage {
            pname = "kernoid";
            version = "0.7.0";

            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./.cargo
                ./.sqlx
                ./crates
                ./kit
              ];
            };

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            cargoBuildFlags = [
              "--bin"
              "kernoid"
            ];

            # Integration tests expect a live PostgreSQL instance with superuser privileges.
            doCheck = false;

            env = {
              SQLX_OFFLINE = "true";
            };

            nativeBuildInputs = [
              pkgs.cmake
              pkgs.pkg-config
            ];

            buildInputs = [
              pkgs.sqlite
              pkgs.aws-lc
            ];

            preBuild = ''
              mkdir -p crates/kernoid-web/dist
              cp -r "${kernoid-web}/login" crates/kernoid-web/dist/login
              cp -r "${kernoid-web}/app" crates/kernoid-web/dist/app
            '';

            meta = {
              description = "One core for email, identity and storage";
              homepage = "https://kernoid.dev";
              license = lib.licenses.agpl3Plus;
              mainProgram = "kernoid";
              platforms = lib.platforms.unix;
            };
          };

          mkStack =
            {
              name,
              relayOnly ? false,
            }:
            pkgs.writeShellApplication {
              inherit name;
              runtimeInputs =
                [
                  kernoid
                  pkgs.postgresql_18
                  pkgs.openssl
                  pkgs.gnugrep
                  pkgs.coreutils
                ]
                ++ lib.optionals (!relayOnly) [
                  pkgs.garage_2
                ];

              text = ''
                STATE_DIR="''${KERNOID_STATE_DIR:-''${XDG_STATE_HOME:-$HOME/.local/state}/kernoid${lib.optionalString relayOnly "-relay"}}"
                ENV_FILE="''${KERNOID_ENV_FILE:-$STATE_DIR/env}"
                PGDATA="$STATE_DIR/postgres"
                RUN_DIR="$STATE_DIR/run"
                LOG_DIR="$STATE_DIR/log"

                mkdir -p "$PGDATA" "$RUN_DIR" "$LOG_DIR"

                if [ ! -f "$ENV_FILE" ]; then
                  umask 077
                  cat >"$ENV_FILE" <<EOF
                POSTGRES_PASSWORD=$(openssl rand -hex 24)
                KERNOID_OWNER_PASSWORD=$(openssl rand -hex 24)
                KERNOID_APP_PASSWORD=$(openssl rand -hex 24)
                KERNOID_MAIN_KEY=$(openssl rand -hex 32)
                GARAGE_RPC_SECRET=$(openssl rand -hex 32)
                S3_ACCESS_KEY_ID=GK$(openssl rand -hex 12)
                S3_SECRET_KEY=$(openssl rand -hex 32)
                EOF
                  chmod 600 "$ENV_FILE"
                  echo "Generated new secrets in $ENV_FILE"
                  echo "Keep KERNOID_MAIN_KEY safe if you want to keep encrypted data across resets."
                fi

                set -a
                # shellcheck disable=SC1090
                source "$ENV_FILE"
                set +a

                PG_PORT="''${KERNOID_PG_PORT:-5432}"
                HTTP_PORT="''${KERNOID_HTTP_PORT:-8080}"
                S3_PORT="''${KERNOID_S3_PORT:-3900}"
                GARAGE_RPC_PORT="''${KERNOID_GARAGE_RPC_PORT:-3901}"
                SMTP_PORT="''${KERNOID_SMTP_PORT:-2525}"
                SUBMISSION_PORT="''${KERNOID_SUBMISSION_PORT:-5587}"
                SUBMISSIONS_PORT="''${KERNOID_SUBMISSIONS_PORT:-5465}"
                IMAP_PORT="''${KERNOID_IMAP_PORT:-5143}"
                IMAPS_PORT="''${KERNOID_IMAPS_PORT:-5993}"
                LDAP_PORT="''${KERNOID_LDAP_PORT:-5389}"
                LDAPS_PORT="''${KERNOID_LDAPS_PORT:-5636}"

                KERNOID_PID=""
                GARAGE_PID=""
                PG_STARTED=0

                cleanup() {
                  trap - EXIT INT TERM
                  echo ""
                  echo "Shutting down kernoid stack..."
                  if [ -n "$KERNOID_PID" ] && kill -0 "$KERNOID_PID" 2>/dev/null; then
                    kill -TERM "$KERNOID_PID" 2>/dev/null || true
                    wait "$KERNOID_PID" 2>/dev/null || true
                  fi
                  if [ -n "$GARAGE_PID" ] && kill -0 "$GARAGE_PID" 2>/dev/null; then
                    kill -TERM "$GARAGE_PID" 2>/dev/null || true
                    wait "$GARAGE_PID" 2>/dev/null || true
                  fi
                  if [ "$PG_STARTED" -eq 1 ]; then
                    pg_ctl -D "$PGDATA" -m fast stop >/dev/null 2>&1 || true
                  fi
                }
                trap cleanup EXIT INT TERM

                # 1. PostgreSQL 18
                if [ ! -f "$PGDATA/PG_VERSION" ]; then
                  echo "Initializing PostgreSQL 18 in $PGDATA..."
                  PW_FILE=$(mktemp)
                  chmod 600 "$PW_FILE"
                  printf '%s\n' "$POSTGRES_PASSWORD" >"$PW_FILE"
                  initdb -D "$PGDATA" -U postgres --encoding=UTF8 --locale=C --auth=scram-sha-256 --pwfile="$PW_FILE" >/dev/null
                  rm -f "$PW_FILE"
                fi

                echo "Starting PostgreSQL on 127.0.0.1:$PG_PORT..."
                pg_ctl -D "$PGDATA" -l "$LOG_DIR/postgres.log" -o "-p $PG_PORT -h 127.0.0.1 -k $RUN_DIR" start >/dev/null
                PG_STARTED=1

                until pg_isready -h 127.0.0.1 -p "$PG_PORT" -U postgres >/dev/null 2>&1; do
                  sleep 0.25
                done

                DB_EXISTS=$(PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'kernoid'")
                if [ "$DB_EXISTS" != "1" ]; then
                  echo "Creating kernoid roles and database..."
                  PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -p "$PG_PORT" -v ON_ERROR_STOP=1 --username postgres --dbname postgres \
                    -v owner_password="$KERNOID_OWNER_PASSWORD" -v app_password="$KERNOID_APP_PASSWORD" <<'SQL'
                CREATE ROLE kernoid_owner LOGIN PASSWORD :'owner_password';
                CREATE ROLE kernoid_app LOGIN PASSWORD :'app_password';
                CREATE DATABASE kernoid OWNER kernoid_owner;
                REVOKE ALL ON DATABASE kernoid FROM PUBLIC;
                GRANT CONNECT ON DATABASE kernoid TO kernoid_app;
                SQL
                fi

                ${lib.optionalString (!relayOnly) ''
                  # 2. Garage object storage
                  GARAGE_META="$STATE_DIR/garage/meta"
                  GARAGE_DATA="$STATE_DIR/garage/data"
                  GARAGE_CONFIG="$STATE_DIR/garage.toml"
                  mkdir -p "$GARAGE_META" "$GARAGE_DATA"

                  umask 077
                  cat >"$GARAGE_CONFIG" <<EOF
                  metadata_dir = "$GARAGE_META"
                  data_dir = "$GARAGE_DATA"
                  db_engine = "lmdb"
                  replication_factor = 1
                  rpc_bind_addr = "127.0.0.1:$GARAGE_RPC_PORT"
                  rpc_public_addr = "127.0.0.1:$GARAGE_RPC_PORT"
                  rpc_secret = "$GARAGE_RPC_SECRET"

                  [s3_api]
                  s3_region = "garage"
                  api_bind_addr = "127.0.0.1:$S3_PORT"
                  EOF

                  echo "Starting Garage on 127.0.0.1:$S3_PORT..."
                  garage -c "$GARAGE_CONFIG" server >"$LOG_DIR/garage.log" 2>&1 &
                  GARAGE_PID=$!

                  until garage -c "$GARAGE_CONFIG" status >/dev/null 2>&1; do
                    if ! kill -0 "$GARAGE_PID" 2>/dev/null; then
                      echo "Garage exited unexpectedly; see $LOG_DIR/garage.log" >&2
                      exit 1
                    fi
                    sleep 0.25
                  done

                  if garage -c "$GARAGE_CONFIG" status | grep -q 'NO ROLE ASSIGNED'; then
                    NODE_ID=$(garage -c "$GARAGE_CONFIG" node id -q | cut -d@ -f1)
                    garage -c "$GARAGE_CONFIG" layout assign -z local -c "''${GARAGE_CAPACITY:-100G}" "$NODE_ID" >/dev/null
                    garage -c "$GARAGE_CONFIG" layout apply --version 1 >/dev/null
                  fi
                  garage -c "$GARAGE_CONFIG" key info kernoid >/dev/null 2>&1 || \
                    garage -c "$GARAGE_CONFIG" key import --yes -n kernoid "$S3_ACCESS_KEY_ID" "$S3_SECRET_KEY" >/dev/null
                  garage -c "$GARAGE_CONFIG" bucket info kernoid >/dev/null 2>&1 || \
                    garage -c "$GARAGE_CONFIG" bucket create kernoid >/dev/null
                  garage -c "$GARAGE_CONFIG" bucket allow --read --write --owner kernoid --key kernoid >/dev/null
                ''}

                # 3. kernoid configuration & migrations
                export KERNOID__DATABASE__URL="postgres://kernoid_app:$KERNOID_APP_PASSWORD@127.0.0.1:$PG_PORT/kernoid"
                export KERNOID__DATABASE__MIGRATE_URL="postgres://kernoid_owner:$KERNOID_OWNER_PASSWORD@127.0.0.1:$PG_PORT/kernoid"
                export KERNOID__ENCRYPTION__MAIN_KEY="$KERNOID_MAIN_KEY"
                export KERNOID__HTTP__LISTEN="127.0.0.1:$HTTP_PORT"
                export KERNOID__HTTP__PUBLIC_SCHEME="''${KERNOID__HTTP__PUBLIC_SCHEME:-http}"
                export KERNOID__HTTP__PUBLIC_PORT="''${KERNOID__HTTP__PUBLIC_PORT:-$HTTP_PORT}"

                ${
                  if relayOnly then
                    ''
                      export KERNOID__BLOB__KIND="database"
                      export KERNOID__SERVICES__MAIL="false"
                      export KERNOID__SERVICES__CALENDARS="false"
                      export KERNOID__SERVICES__FILES="false"
                      export KERNOID__SERVICES__RELAY="true"
                      export KERNOID__RELAY__DOMAINS="''${KERNOID__RELAY__DOMAINS:-[\"kernoid\", \"aktujo\"]}"
                    ''
                  else
                    ''
                      TLS_CERT="$STATE_DIR/mail-cert.pem"
                      TLS_KEY="$STATE_DIR/mail-key.pem"
                      if [ ! -f "$TLS_CERT" ] || [ ! -f "$TLS_KEY" ]; then
                        openssl req -x509 -newkey rsa:4096 -nodes \
                          -keyout "$TLS_KEY" \
                          -out "$TLS_CERT" \
                          -days 365 -subj "/CN=localhost" >/dev/null 2>&1
                        chmod 600 "$TLS_KEY"
                      fi

                      export KERNOID__MAIL__TLS__CERTIFICATE="$TLS_CERT"
                      export KERNOID__MAIL__TLS__KEY="$TLS_KEY"

                      export KERNOID__BLOB__KIND="s3"
                      export KERNOID__BLOB__ENDPOINT="http://127.0.0.1:$S3_PORT"
                      export KERNOID__BLOB__REGION="garage"
                      export KERNOID__BLOB__ALLOW_HTTP="true"
                      export KERNOID__BLOB__BUCKET="kernoid"
                      export KERNOID__BLOB__ACCESS_KEY_ID="$S3_ACCESS_KEY_ID"
                      export KERNOID__BLOB__SECRET_ACCESS_KEY="$S3_SECRET_KEY"
                      export KERNOID__SMTP__HOSTNAME="''${KERNOID_MAIL_HOSTNAME:-mail.localhost}"
                      export KERNOID__SMTP__LISTEN="127.0.0.1:$SMTP_PORT"
                      export KERNOID__SMTP__SUBMISSION_LISTEN="127.0.0.1:$SUBMISSION_PORT"
                      export KERNOID__SMTP__SUBMISSIONS_LISTEN="127.0.0.1:$SUBMISSIONS_PORT"
                      export KERNOID__IMAP__LISTEN="127.0.0.1:$IMAP_PORT"
                      export KERNOID__IMAP__TLS_LISTEN="127.0.0.1:$IMAPS_PORT"
                      export KERNOID__LDAP__LISTEN="127.0.0.1:$LDAP_PORT"
                      export KERNOID__LDAP__TLS_LISTEN="127.0.0.1:$LDAPS_PORT"
                    ''
                }

                echo "Running database migrations..."
                kernoid migrate
                unset KERNOID__DATABASE__MIGRATE_URL

                echo ""
                echo "kernoid is starting!"
                echo "  HTTP API & Web UI : http://localhost:$HTTP_PORT"
                echo "  Readiness check   : http://localhost:$HTTP_PORT/readyz"
                echo "  State directory   : $STATE_DIR"
                echo "  Logs              : $LOG_DIR"
                echo "  CLI (new terminal): nix run .#cli -- instance list"
                echo ""

                kernoid serve &
                KERNOID_PID=$!
                wait "$KERNOID_PID"
              '';
            };

          kernoid-stack = mkStack {
            name = "kernoid-stack";
            relayOnly = false;
          };

          kernoid-relay-stack = mkStack {
            name = "kernoid-relay-stack";
            relayOnly = true;
          };

          kernoid-cli = pkgs.writeShellApplication {
            name = "kernoid-cli";
            runtimeInputs = [ kernoid ];
            text = ''
              STATE_DIR="''${KERNOID_STATE_DIR:-''${XDG_STATE_HOME:-$HOME/.local/state}/kernoid}"
              ENV_FILE="''${KERNOID_ENV_FILE:-$STATE_DIR/env}"

              if [ ! -f "$ENV_FILE" ]; then
                echo "No stack env file found at $ENV_FILE." >&2
                echo "Start the stack first with: nix run" >&2
                exit 1
              fi

              set -a
              # shellcheck disable=SC1090
              source "$ENV_FILE"
              set +a

              PG_PORT="''${KERNOID_PG_PORT:-5432}"
              HTTP_PORT="''${KERNOID_HTTP_PORT:-8080}"
              S3_PORT="''${KERNOID_S3_PORT:-3900}"
              SMTP_PORT="''${KERNOID_SMTP_PORT:-2525}"
              SUBMISSION_PORT="''${KERNOID_SUBMISSION_PORT:-5587}"
              SUBMISSIONS_PORT="''${KERNOID_SUBMISSIONS_PORT:-5465}"
              IMAP_PORT="''${KERNOID_IMAP_PORT:-5143}"
              IMAPS_PORT="''${KERNOID_IMAPS_PORT:-5993}"
              LDAP_PORT="''${KERNOID_LDAP_PORT:-5389}"
              LDAPS_PORT="''${KERNOID_LDAPS_PORT:-5636}"

              if [ -f "$STATE_DIR/mail-cert.pem" ] && [ -f "$STATE_DIR/mail-key.pem" ]; then
                export KERNOID__MAIL__TLS__CERTIFICATE="$STATE_DIR/mail-cert.pem"
                export KERNOID__MAIL__TLS__KEY="$STATE_DIR/mail-key.pem"
              fi

              export KERNOID__DATABASE__URL="postgres://kernoid_app:$KERNOID_APP_PASSWORD@127.0.0.1:$PG_PORT/kernoid"
              export KERNOID__BLOB__KIND="s3"
              export KERNOID__BLOB__ENDPOINT="http://127.0.0.1:$S3_PORT"
              export KERNOID__BLOB__REGION="garage"
              export KERNOID__BLOB__ALLOW_HTTP="true"
              export KERNOID__BLOB__BUCKET="kernoid"
              export KERNOID__BLOB__ACCESS_KEY_ID="$S3_ACCESS_KEY_ID"
              export KERNOID__BLOB__SECRET_ACCESS_KEY="$S3_SECRET_KEY"
              export KERNOID__ENCRYPTION__MAIN_KEY="$KERNOID_MAIN_KEY"
              export KERNOID__HTTP__PUBLIC_SCHEME="''${KERNOID__HTTP__PUBLIC_SCHEME:-http}"
              export KERNOID__HTTP__PUBLIC_PORT="''${KERNOID__HTTP__PUBLIC_PORT:-$HTTP_PORT}"
              export KERNOID__SMTP__HOSTNAME="''${KERNOID_MAIL_HOSTNAME:-mail.localhost}"
              export KERNOID__SMTP__LISTEN="127.0.0.1:$SMTP_PORT"
              export KERNOID__SMTP__SUBMISSION_LISTEN="127.0.0.1:$SUBMISSION_PORT"
              export KERNOID__SMTP__SUBMISSIONS_LISTEN="127.0.0.1:$SUBMISSIONS_PORT"
              export KERNOID__IMAP__LISTEN="127.0.0.1:$IMAP_PORT"
              export KERNOID__IMAP__TLS_LISTEN="127.0.0.1:$IMAPS_PORT"
              export KERNOID__LDAP__LISTEN="127.0.0.1:$LDAP_PORT"
              export KERNOID__LDAP__TLS_LISTEN="127.0.0.1:$LDAPS_PORT"

              exec kernoid "$@"
            '';
          };
        in
        {
          default = kernoid;
          inherit
            kernoid
            kernoid-wasm
            kernoid-web
            kernoid-stack
            kernoid-relay-stack
            kernoid-cli
            ;
        }
      );

      apps = forAllSystems (
        { system, ... }:
        let
          pkgs' = self.packages.${system};
        in
        {
          default = {
            type = "app";
            program = "${pkgs'.kernoid-stack}/bin/kernoid-stack";
            meta.description = "Run the full local kernoid stack (PostgreSQL 18 + Garage 2 + kernoid)";
          };
          relay = {
            type = "app";
            program = "${pkgs'.kernoid-relay-stack}/bin/kernoid-relay-stack";
            meta.description = "Run the minimal kernoid relay stack (PostgreSQL 18 + kernoid relay)";
          };
          cli = {
            type = "app";
            program = "${pkgs'.kernoid-cli}/bin/kernoid-cli";
            meta.description = "Run kernoid CLI commands against the local Nix stack";
          };
          kernoid = {
            type = "app";
            program = "${pkgs'.kernoid}/bin/kernoid";
            meta.description = "Run the kernoid binary directly";
          };
        }
      );

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.rustc
              pkgs.cargo
              pkgs.clippy
              pkgs.rustfmt
              pkgs.rust-analyzer
              pkgs.wasm-bindgen-cli_0_2_129
              pkgs.llvmPackages.clang-unwrapped
              pkgs.llvmPackages.llvm
              pkgs.nodejs_26
              pkgs.pnpm_12
              pkgs.postgresql_18
              pkgs.garage_2
              pkgs.sqlx-cli
              pkgs.cmake
              pkgs.pkg-config
              pkgs.sqlite
              pkgs.openssl
              pkgs.reuse
            ];

            shellHook = ''
              export CC_wasm32_unknown_unknown="${pkgs.llvmPackages.clang-unwrapped}/bin/clang"
              export AR_wasm32_unknown_unknown="${pkgs.llvmPackages.llvm}/bin/llvm-ar"
              export SQLX_OFFLINE="true"
            '';
          };
        }
      );
    };
}
