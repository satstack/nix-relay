# Shared web-of-trust policy module (docs/wot.md):
# blossom-gate, strfry-policy (the strfry write-policy plugin) and read-gate
# (the read-side websocket proxy).
{
  lib,
  buildGoModule,
  # blossom-server's source: the usage query is tested against its migrations,
  # so bumping the input rechecks the schema the gate reads. null skips that test.
  blossomServerSrc ? null,
}:
buildGoModule {
  pname = "relay-policy";
  version = "0.2.0";
  src = lib.cleanSource ./relay-policy;
  vendorHash = "sha256-e8/O4wUuKtBH2+rv9tUiqc8EWWsZqde3QedVvCrrBgc=";
  env = {
    CGO_ENABLED = "0";
  }
  // lib.optionalAttrs (blossomServerSrc != null) { BLOSSOM_SRC = "${blossomServerSrc}"; };
  ldflags = [ "-s" "-w" ];
  meta = {
    description = "Web-of-trust admission policy for nix-relay (blossom-gate, strfry-policy, read-gate)";
    mainProgram = "blossom-gate";
  };
}
