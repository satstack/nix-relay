# Deno for blossom-server and the relay's scripts, from the official release:
# nixpkgs has 2.9.8, whose V8 has a memory corruption bug in JSON.parse
# (CVE-2026-143945), and both parse JSON from anyone. Replace with nixpkgs' deno
# once that is 2.9.9 or later.
{
  lib,
  stdenv,
  stdenvNoCC,
  fetchurl,
  unzip,
  autoPatchelfHook,
}:
let
  releases = {
    x86_64-linux = {
      target = "x86_64-unknown-linux-gnu";
      sha256 = "8ce63c0f2940d01c56d01c24669876398f2308ace98791f0648e882e09cb2b63";
    };
    aarch64-linux = {
      target = "aarch64-unknown-linux-gnu";
      sha256 = "1bd35139f9c0834e9b79d251584109cbe645954262f6378de313dae527d98e2c";
    };
  };
  inherit (stdenvNoCC.hostPlatform) system;
  release = releases.${system} or (throw "deno.nix: no release for ${system}");
in
stdenvNoCC.mkDerivation (finalAttrs: {
  pname = "deno";
  version = "2.9.10";

  src = fetchurl {
    url = "https://github.com/denoland/deno/releases/download/v${finalAttrs.version}/deno-${release.target}.zip";
    inherit (release) sha256;
  };

  nativeBuildInputs = [
    unzip
    autoPatchelfHook
  ];
  buildInputs = [ stdenv.cc.cc.lib ];
  sourceRoot = ".";

  installPhase = ''
    runHook preInstall
    install -Dm755 deno "$out/bin/deno"
    # sharp (blossom-server's image library) is a prebuilt npm module that needs
    # libstdc++, and finds it only if Deno has loaded it already.
    patchelf --add-needed libstdc++.so.6 "$out/bin/deno"
    runHook postInstall
  '';

  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    HOME=$TMPDIR "$out/bin/deno" --version | grep -F "deno ${finalAttrs.version}"
    runHook postInstallCheck
  '';

  meta = {
    description = "Secure runtime for JavaScript and TypeScript";
    homepage = "https://deno.com";
    license = lib.licenses.mit;
    mainProgram = "deno";
    platforms = lib.attrNames releases;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
})
