# SPDX-License-Identifier: AGPL-3.0-or-later
# kernoid built with Nix: the WebAssembly of the kit (e2e, vault, pdf), the web builds (login UI, web app) and the server
# with both built in – the same steps as the Dockerfile. Based on the flake of kernoid/kernoid#1 (Ophelia G. Benn).
{
  lib,
  pkgs,
  # A rustPlatform with the toolchain of rust-toolchain.toml (flake.nix makes it with rust-overlay).
  rustPlatform,
}:
let
  root = ../.;
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;
  # wasm-bindgen-cli must be the version of wasm-bindgen in kit/Cargo.lock (kit/crypt/scripts/wasm-bindgen-version.sh).
  wasmBindgenVersion =
    (lib.findFirst (p: p.name == "wasm-bindgen") null (lib.importTOML ../kit/Cargo.lock).package)
    .version;
  wasm-bindgen-cli =
    pkgs."wasm-bindgen-cli_${lib.replaceStrings [ "." ] [ "_" ] wasmBindgenVersion}"
      or (throw "nixpkgs has no wasm-bindgen-cli ${wasmBindgenVersion}; update nixpkgs or package it");

  kitSrc = lib.fileset.toSource {
    root = ../kit;
    fileset = lib.fileset.unions (
      [
        ../kit/Cargo.toml
        ../kit/Cargo.lock
        # No member, but what kernoid-pdf stands on.
        ../kit/hayro
      ]
      ++ map (name: ../kit + "/${name}") (lib.importTOML ../kit/Cargo.toml).workspace.members
    );
  };

  kernoid-wasm = rustPlatform.buildRustPackage {
    pname = "kernoid-wasm";
    inherit version;
    src = kitSrc;
    cargoLock.lockFile = ../kit/Cargo.lock;
    nativeBuildInputs = [
      wasm-bindgen-cli
      pkgs.llvmPackages.clang-unwrapped
      pkgs.llvmPackages.llvm
    ];
    # The vault's SQLite (sqlite-wasm-rs) is C, compiled with clang and archived with llvm-ar.
    env = {
      CC_wasm32_unknown_unknown = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";
      AR_wasm32_unknown_unknown = "${pkgs.llvmPackages.llvm}/bin/llvm-ar";
    };
    buildPhase = ''
      runHook preBuild
      cargo rustc --offline --locked --release --target wasm32-unknown-unknown \
        --manifest-path crypt/Cargo.toml --no-default-features --features openpgp-wasm --lib --crate-type cdylib
      cargo rustc --offline --locked --release --target wasm32-unknown-unknown \
        --manifest-path spaces/Cargo.toml --no-default-features --features wasm --lib --crate-type cdylib
      patchShebangs pdf/scripts
      CARGO_NET_OFFLINE=true pdf/scripts/build-wasm.sh "$PWD/pdf-wasm"
      runHook postBuild
    '';
    doCheck = false;
    installPhase = ''
      runHook preInstall
      wasm-bindgen --target web --out-dir "$out/e2e" --out-name kernoid_e2e \
        target/wasm32-unknown-unknown/release/kernoid_crypt.wasm
      wasm-bindgen --target web --out-dir "$out/vault" --out-name kernoid_vault \
        target/wasm32-unknown-unknown/release/kernoid_spaces.wasm
      cp -r pdf-wasm "$out/pdf"
      runHook postInstall
    '';
    meta = {
      description = "WebAssembly of kernoid-crypt (OpenPGP), kernoid-spaces (vaults) and kernoid-pdf for the web app";
      license = lib.licenses.mit;
    };
  };

  # web/, and what it takes by path as source: the TypeScript SDK (kit/ts) and what draws PDFs (kit/pdf/web).
  webSrc = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      (lib.fileset.difference ../web (
        lib.fileset.unions (
          map (p: lib.fileset.maybeMissing p) [
            ../web/node_modules
            ../web/login/dist
            ../web/app/dist
            ../web/e2e/dist
            ../web/vault/dist
          ]
        )
      ))
      ../kit/ts/package.json
      ../kit/ts/src
      ../kit/pdf/web/package.json
      ../kit/pdf/web/src
    ];
  };

  kernoid-web = pkgs.stdenv.mkDerivation (finalAttrs: {
    pname = "kernoid-web";
    inherit version;
    src = webSrc;
    sourceRoot = "source/web";
    pnpmDeps = pkgs.fetchPnpmDeps {
      inherit (finalAttrs)
        pname
        version
        src
        sourceRoot
        ;
      pnpm = pkgs.pnpm_12;
      fetcherVersion = 5;
      # Changes with web/pnpm-lock.yaml: build, and take the hash the error names.
      hash = "sha256-1v6Ogt6/n8od4jK3VuPVP7VxveHvB4zaWUKGK/R/ia0=";
    };
    nativeBuildInputs = [
      pkgs.nodejs_26
      pkgs.pnpm_12
      pkgs.pnpmConfigHook
    ];
    preBuild = ''
      cp -r ${kernoid-wasm}/e2e e2e/dist
      cp -r ${kernoid-wasm}/vault vault/dist
      # Only sourceRoot is made writable.
      chmod -R u+w ../kit
      cp -r ${kernoid-wasm}/pdf ../kit/pdf/web/wasm
      chmod -R u+w e2e/dist vault/dist ../kit/pdf/web/wasm
    '';
    buildPhase = ''
      runHook preBuild
      pnpm --filter @kernoid/login --filter @kernoid/app run build
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      mkdir -p $out
      cp -r login/dist $out/login
      cp -r app/dist $out/app
      runHook postInstall
    '';
    meta = {
      description = "kernoid's login UI and web app, built";
      license = lib.licenses.agpl3Plus;
    };
  });

  serverSrc = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../sqlx.toml
      ../.cargo
      ../.sqlx
      ../crates
      ../kit
    ];
  };

  # The relay by itself (docs/relay.md): no web builds, no queries of an installation.
  kernoid-relay = rustPlatform.buildRustPackage {
    pname = "kernoid-relay";
    inherit version;
    src = serverSrc;
    cargoLock.lockFile = ../Cargo.lock;
    buildNoDefaultFeatures = true;
    buildFeatures = [ "program" ];
    cargoBuildFlags = [
      "-p"
      "kernoid-relay"
    ];
    # As for kernoid, below.
    preBuild = "export AWS_LC_SYS_USE_SYSTEM=0 LIBSQLITE3_SYS_USE_PKG_CONFIG=0";
    nativeBuildInputs = [ pkgs.cmake ];
    doCheck = false;
    postInstall = "install -Dm644 crates/kernoid-relay/licenses.txt -t $out/share/doc/kernoid-relay";
    meta = {
      description = "A relay of end-to-end encrypted spaces by itself";
      homepage = "https://kernoid.dev/relay/";
      license = lib.licenses.agpl3Plus;
      mainProgram = "kernoid-relay";
      platforms = lib.platforms.unix;
    };
  };

  kernoid = rustPlatform.buildRustPackage {
    pname = "kernoid";
    inherit version;
    src = serverSrc;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--bin"
      "kernoid"
    ];
    # Without web/, crates/kernoid-web takes the builds from its dist/ (build.rs).
    preBuild = ''
      # AWS-LC from aws-lc-sys' own sources, as the image and CI build it – not nixpkgs' (another version). nixpkgs'
      # cargo setup hook exports 1, so this goes here and not into env.
      export AWS_LC_SYS_USE_SYSTEM=0
      # The same for SQLite (the relay by itself), which sqlx brings along.
      export LIBSQLITE3_SYS_USE_PKG_CONFIG=0
      mkdir -p crates/kernoid-web/dist
      cp -r ${kernoid-web}/login crates/kernoid-web/dist/login
      cp -r ${kernoid-web}/app crates/kernoid-web/dist/app
    '';
    # aws-lc-sys (rustls' crypto) builds AWS-LC with CMake.
    nativeBuildInputs = [ pkgs.cmake ];
    env.SQLX_OFFLINE = "true";
    # The tests need PostgreSQL with a superuser; CI runs them (and the NixOS test runs the binary).
    doCheck = false;
    postInstall = "install -Dm644 crates/kernoid/licenses.txt -t $out/share/doc/kernoid";
    meta = {
      description = "One core for mail, identity and files – and everything built on it";
      homepage = "https://kernoid.dev";
      license = lib.licenses.agpl3Plus;
      mainProgram = "kernoid";
      platforms = lib.platforms.unix;
    };
  };
in
{
  inherit
    kernoid
    kernoid-relay
    kernoid-web
    kernoid-wasm
    ;
}
