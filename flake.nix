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
    # For a virtual machine on its hypervisor (`lib.machine`) and the test of that: files alone, since uflosc's own flake
    # has kernoid as an input.
    uflosc = {
      url = "https://github.com/uflosc/uflosc/archive/refs/tags/v0.2.0.tar.gz";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      uflosc,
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

      # A server as a virtual machine on a hypervisor of uflosc (docs/nixos.md): `machine "x86_64-linux" [ modules ]`, a system
      # for nixosConfigurations. In its config.system.build are uflosc-image, what the hypervisor makes the machine from,
      # and toplevel, for its updates.
      lib.machine =
        platform: modules:
        lib.nixosSystem {
          modules = [
            { nixpkgs.hostPlatform = platform; }
            # It imports a file of nixpkgs by pkgs.path, which Nix copies to the store first, and `nix flake check --no-build`
            # does not. The input itself is there.
            (
              { pkgs, ... }@args:
              import "${uflosc}/nix/image.nix" (
                args
                // {
                  pkgs = pkgs // {
                    path = nixpkgs.outPath;
                  };
                }
              )
            )
            "${uflosc}/nix/guest.nix"
            self.nixosModules.kernoid
            ./nix/machine.nix
          ]
          ++ modules;
        };

      # On a Mac the machines run there too (Apple's virtualisation); an aarch64-linux builder has to build them.
      checks = forAllSystems (
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system;
          linux = lib.replaceStrings [ "darwin" ] [ "linux" ] system;
          test =
            module:
            lib.nixos.runTest {
              imports = [ module ];
              hostPkgs = pkgs;
              node.pkgs = nixpkgs.legacyPackages.${linux};
            };
          module = self.nixosModules.kernoid;
        in
        {
          nixos = test (import ./nix/test.nix { inherit module; });
          backup = test (import ./nix/test-backup.nix { inherit module; });
        }
        // lib.optionalAttrs (system == linux) {
          systems = import ./nix/eval.nix {
            inherit nixpkgs system;
            modules = self.nixosModules;
            inherit (self.lib) machine;
          };
          # KVM inside KVM.
          uflosc = test (
            import ./nix/test-uflosc.nix {
              inherit uflosc;
              machine = self.lib.machine linux;
            }
          );
        }
      );

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
