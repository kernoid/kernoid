# SPDX-License-Identifier: AGPL-3.0-or-later
# kernoid for Nix: the packages, a NixOS module (also for devenv machines, deploy/devenv) and a NixOS test.
# Docker Compose and the Kubernetes operator stay the main ways to run kernoid; this one is for NixOS hosts.
{
  description = "kernoid: one core for mail, identity and files – and everything built on it";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    # The toolchain of rust-toolchain.toml (the one CI and the image build with), not nixpkgs' rustc.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      packagesFor =
        pkgs:
        let
          toolchain = (rust-overlay.lib.mkRustBin { } pkgs).fromRustupToolchainFile ./rust-toolchain.toml;
        in
        import ./nix/packages.nix {
          inherit lib pkgs;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = toolchain;
            rustc = toolchain;
          };
        };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          built = packagesFor pkgs;
        in
        built // { default = built.kernoid; }
      );

      overlays.default = final: _prev: { inherit (packagesFor final) kernoid kernoid-relay; };

      # services.kernoid; the package defaults to this flake's.
      nixosModules.kernoid =
        { pkgs, lib, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.kernoid.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.kernoid;
        };
      # services.kernoid-relay: the relay by itself.
      nixosModules.kernoid-relay =
        { pkgs, lib, ... }:
        {
          imports = [ ./nix/relay.nix ];
          services.kernoid-relay.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.kernoid-relay;
        };
      nixosModules.default = self.nixosModules.kernoid;

      checks =
        let
          test = import ./nix/test.nix { module = self.nixosModules.kernoid; };
        in
        lib.genAttrs (lib.filter (lib.hasSuffix "-linux") systems) (system: {
          nixos = nixpkgs.legacyPackages.${system}.testers.runNixOSTest test;
          systems = import ./nix/eval.nix {
            inherit nixpkgs system;
            modules = self.nixosModules;
          };
        })
        // {
          # The machine is aarch64-linux, QEMU runs on macOS (Apple's virtualisation).
          aarch64-darwin.nixos = lib.nixos.runTest {
            imports = [ test ];
            hostPkgs = nixpkgs.legacyPackages.aarch64-darwin;
            node.pkgs = nixpkgs.legacyPackages.aarch64-linux;
          };
        };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
