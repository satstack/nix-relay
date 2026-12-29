{
  description = "NixOS orchestration for strfry Nostr relays";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Blossom blob server: package + NixOS module (services.blossom-server).
    # Don't make its nixpkgs follow ours: its bundle hashes only match the Deno
    # version in its own lock.
    blossom-server.url = "github:hzrd149/blossom-server/v6.5.0";
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-unstable,
      blossom-server,
      ...
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      strfryFor = pkgs: import ./packages/strfry.nix pkgs;
      relayPackagesFor =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkgsUnstable = nixpkgs-unstable.legacyPackages.${system};
        in
        {
          strfry = strfryFor pkgs;
          deno = pkgsUnstable.deno;
          # landing.notice, .header and .css: who may upload, the relay's header bar
          # (docs/blossom.md, "Landing page").
          blossom-server = blossom-server.packages.${system}.blossom-server.overrideAttrs (old: {
            patches = (old.patches or [ ]) ++ [ ./packages/blossom-server/landing.patch ];
          });
          relay-policy = pkgs.callPackage ./packages/relay-policy.nix { blossomServerSrc = blossom-server; };
          relay-web = pkgs.callPackage ./packages/relay-web.nix { };
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          relayPkgs = relayPackagesFor system;
        in
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          inherit (relayPkgs) strfry deno blossom-server relay-policy relay-web;
          default = relayPkgs.strfry;
          # Grafana dashboards (docs/dashboard.md), for a Grafana file
          # provider: `options.path = <this>`, or link relay.json into a dir.
          grafana-dashboards = pkgs.runCommand "nix-relay-grafana-dashboards" { } ''
            mkdir $out
            cp ${./grafana}/*.json $out/
          '';
        }
      );

      # `nix develop .#relay-web`: what packages/relay-web/dev.sh needs.
      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          relay-web = pkgs.mkShell {
            packages = [
              pkgs.go
              pkgs.tailwindcss_4
              pkgs.watchexec
            ];
            env.CGO_ENABLED = "0";
          };
        }
      );

      overlays = forAllSystems (
        system:
        final: prev: {
          strfry = strfryFor prev;
        }
      );

      checks.x86_64-linux.blossom-gate = import ./tests/blossom-gate.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      checks.x86_64-linux.read-gate = import ./tests/read-gate.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      checks.x86_64-linux.write-policy = import ./tests/write-policy.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      checks.x86_64-linux.retention = import ./tests/retention.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      checks.x86_64-linux.compact = import ./tests/compact.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      checks.x86_64-linux.relay-web = import ./tests/relay-web.nix {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        nixosModule = self.nixosModules.default;
      };

      nixosModules.default = import ./modules/default.nix {
        inherit relayPackagesFor;
        blossomModule = blossom-server.nixosModules.default;
      };
    };
}
