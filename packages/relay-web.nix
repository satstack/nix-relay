# relay-web: the relay's own web pages, in place of strfry's stock page
# (docs/relay-web.md). The Tailwind v4 CLI writes static/app.css before
# `go build` embeds it; accents are runtime CSS variables, so one build serves
# every host.
{
  lib,
  buildGoModule,
  tailwindcss_4,
}:
buildGoModule {
  pname = "relay-web";
  version = "0.2.0";
  # relay-policy's tier lookup comes along for /wot: go.mod's `replace` finds
  # it at ../relay-policy.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      # What dev.sh leaves behind isn't source, but a `path:` build sees it.
      (lib.fileset.difference ./relay-web (
        lib.fileset.unions [
          (lib.fileset.maybeMissing ./relay-web/.dev)
          (lib.fileset.maybeMissing ./relay-web/dev.json)
          (lib.fileset.maybeMissing ./relay-web/static/app.css)
        ]
      ))
      ./relay-policy/go.mod
      ./relay-policy/go.sum
      ./relay-policy/snapshot
      ./relay-policy/tiers
    ];
  };
  modRoot = "relay-web";
  # Not `go mod vendor`: it would copy relay-policy into the fixed-output
  # goModules, and until someone changed vendorHash, relay-web would go on
  # building with the old tier lookup. This way only outside modules are
  # pinned by the hash.
  proxyVendor = true;
  vendorHash = "sha256-oiVrzjtSwFWISa16SwrN5+HKt8niGqH/47Q4X5XINyQ=";
  nativeBuildInputs = [ tailwindcss_4 ];
  env.CGO_ENABLED = "0";
  preBuild = ''
    tailwindcss -i web/input.css -o static/app.css --minify
  '';
  # The vendor derivation inherits preBuild; it needs no CSS.
  overrideModAttrs = _: _: { preBuild = ""; };
  ldflags = [ "-s" "-w" ];
  meta = {
    description = "Web pages for a nix-relay strfry relay: info, admin, apps, status, operator pages, publications";
    mainProgram = "relay-web";
  };
}
