# Flake entry module: curated package defaults for services.nixRelay.
{ relayPackagesFor, blossomModule }:
{
  lib,
  pkgs,
  ...
}:
let
  relayPkgs = relayPackagesFor pkgs.stdenv.hostPlatform.system;
in
{
  imports = [
    ./strfry-relay.nix
    # Upstream's services.blossom-server, wrapped by services.nixRelay.blossom.
    blossomModule
    ./blossom.nix
    ./read-gate.nix
    ./write-policy.nix
    ./retention.nix
    ./relay-web.nix
  ];

  services.nixRelay.package = lib.mkDefault relayPkgs.strfry;
  services.nixRelay.denoPackage = lib.mkDefault relayPkgs.deno;
  services.blossom-server.package = lib.mkDefault relayPkgs.blossom-server;
  services.nixRelay.blossom.gate.package = lib.mkDefault relayPkgs.relay-policy;
  services.nixRelay.readGate.package = lib.mkDefault relayPkgs.relay-policy;
  services.nixRelay.writePolicy.package = lib.mkDefault relayPkgs.relay-policy;
  services.nixRelay.retention.package = lib.mkDefault relayPkgs.relay-policy;
  services.nixRelay.web.package = lib.mkDefault relayPkgs.relay-web;
}
