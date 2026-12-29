# End to end: Caddy → blossom-gate (forward_auth) → blossom-server, with nak
# signing the BUD-11 auth events; then blossom-prune against `nak serve` as the
# relay holding kind 0. Run: nix build .#checks.x86_64-linux.blossom-gate
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "blossom-gate";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [
        pkgs.nak
        pkgs.curl
        pkgs.jq
      ];
      services.caddy = {
        enable = true;
        globalConfig = "auto_https off";
      };
      services.nixRelay.blossom = {
        enable = true;
        domain = "http://localhost";
        maxBlobSize = 1500000;
        prune = {
          enable = true;
          dryRun = false;
          relayUrl = "ws://127.0.0.1:10547";
          strangerKeep = "20s";
          minKeep = "1s";
          onCalendar = "2099-01-01"; # started by the test
        };
        gate = {
          enable = true;
          snapshotFile = "/var/lib/wot/wot.tsv";
          pollInterval = "1s";
          # secret key 1, filled in by the test (its pubkey is fixed).
          allow."79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" = "tier0";
          tiers = [
            {
              name = "tier0";
              match.hop = 0;
              maxSize = 2000000; # above maxBlobSize: raises blossom-server's limit
              types = [ "*" ];
              keep = null;
            }
            {
              name = "hop1";
              match.hop = 1;
              quota = "1M";
              types = [ "*" ];
              keep = "730d";
            }
            {
              name = "hop2";
              match = {
                hop = 2;
                status = "active";
              };
              quota = 3000;
              types = [ "image/*" ];
              keep = "20s";
            }
          ];
        };
      };
      systemd.tmpfiles.rules = [ "d /var/lib/wot 0755 root root -" ];
      # An in-memory relay for the kind 0 blossom-prune reads.
      systemd.services.nak-relay = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.nak}/bin/nak serve --hostname 127.0.0.1";
      };
    };

  testScript = ''
    import base64, time

    machine.wait_for_unit("blossom-server.service")
    machine.wait_for_unit("blossom-gate.service")
    machine.wait_for_unit("caddy.service")
    machine.wait_for_open_port(3000)
    machine.wait_for_open_port(80)
    machine.wait_for_open_port(10547)

    def sec(n):
        return f"{n:064x}"

    def pub(n):
        return machine.succeed(f"nak key public {sec(n)}").strip()

    assert pub(1) == "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", pub(1)

    def auth(n, verb="upload", sha=None):
        exp = int(time.time()) + 600
        x = f"-t x={sha}" if sha else ""
        ev = machine.succeed(
            f"nak event -q -k 24242 -c upload -t t={verb} -t expiration={exp} {x} --sec {sec(n)}"
        ).strip()
        return "Nostr " + base64.b64encode(ev.encode()).decode()

    def put(n, size, ctype="image/png", path="/upload", verb="upload", extra=""):
        machine.succeed(f"head -c {size} /dev/urandom > /tmp/blob")
        sha = machine.succeed("sha256sum /tmp/blob | cut -c1-64").strip()
        hdr = f"-H 'Authorization: {auth(n, verb, sha)}'" if n else ""
        out = machine.succeed(
            f"curl -s -o /tmp/body -D /tmp/headers -w '%{{http_code}}' -X PUT "
            f"{hdr} -H 'Content-Type: {ctype}' {extra} --data-binary @/tmp/blob http://localhost{path}"
        )
        headers = machine.succeed("cat /tmp/headers").lower()
        reason = ""
        for line in headers.splitlines():
            if line.startswith("x-reason:"):
                reason = line.split(":", 1)[1].strip()
        return int(out), reason, headers

    def expect(got, status, reason=""):
        code, why, headers = got
        ok = code == status or (status == 200 and code == 201)
        assert ok, f"got {code} {why!r}, want {status}"
        assert reason.lower() in why, f"reason {why!r}, want {reason!r}"
        return headers

    with subtest("before a snapshot: allow list only, everyone else 503"):
        expect(put(1, 1000, "application/zip"), 200)
        expect(put(2, 1000), 503, "web of trust not loaded")

    machine.succeed(
        "printf '# frenometer wot v1\\n# generated %s\\npubkey\\thop\\tstatus\\tfollowers\\thop1_followers\\tppr\\trank\\n' "
        "$(date -u +%Y-%m-%dT%H:%M:%SZ) > /var/lib/wot/tmp && "
        f"printf '{pub(2)}\\t1\\tactive\\t1\\t1\\t0.1\\t0.1\\n{pub(3)}\\t2\\tactive\\t1\\t1\\t0.01\\t0.01\\n"
        f"{pub(4)}\\t3\\tinactive\\t1\\t0\\t0.001\\t0.001\\n{pub(5)}\\t1\\tleaked\\t1\\t1\\t0.1\\t0.1\\n' >> /var/lib/wot/tmp && "
        "mv /var/lib/wot/tmp /var/lib/wot/wot.tsv"
    )
    machine.wait_until_succeeds("journalctl -u blossom-gate | grep -q 'snapshot loaded'")

    with subtest("tiers"):
        expect(put(2, 1000, "application/pdf"), 200)
        expect(put(4, 1000), 403, "not in this server's web of trust")
        expect(put(5, 1000), 403, "leaked")
        expect(put(9, 1000), 403, "not in this server's web of trust")
        expect(put(0, 1000), 401, "authorization required")
        expect(put(3, 1000, "application/zip"), 415, "not allowed for your tier")
        expect(put(2, 1000, verb="media"), 401, "does not match")

    with subtest("refusals carry CORS headers so browsers can read X-Reason"):
        headers = expect(put(4, 1000), 403)
        assert "access-control-allow-origin: *" in headers, headers
        assert "access-control-expose-headers: x-reason" in headers, headers

    with subtest("quota from blossom-server's database, through the group"):
        expect(put(3, 2000), 200)
        expect(put(3, 2000), 429, "quota of 3 kB reached (2 kB used)")
        # A client can't claim a smaller size: Caddy overwrites the header.
        expect(put(3, 2000, extra="-H 'X-Gate-Content-Length: 1'"), 429)
        expect(put(3, 500), 200)
        avatar = machine.succeed("sha256sum /tmp/blob | cut -c1-64").strip()
        expect(put(3, 400), 200)
        expired = machine.succeed("sha256sum /tmp/blob | cut -c1-64").strip()
        hop3_uploaded = time.time()

    with subtest("BUD-06 preflight"):
        code = machine.succeed(
            f"curl -s -o /dev/null -w '%{{http_code}}' -I -H 'Authorization: {auth(3)}' "
            "-H 'X-Content-Length: 2000' -H 'X-Content-Type: image/png' -H 'X-SHA-256: " + "a" * 64 + "' "
            "http://localhost/upload"
        )
        assert code == "429", code

    with subtest("mirror only for all-types tiers; odd paths refused"):
        expect(put(3, 10, "application/json", path="/mirror"), 403, "mirror is not available")
        # Key 4 is outside the web of trust: no spelling may reach an upload handler.
        for path in ["//upload", "/UPLOAD", "/upload/../upload", "/x/../upload", "/upload/", "/%75pload", "/media", "/mirror"]:
            code, why, _ = put(4, 100, path=path, extra="--path-as-is")
            assert code not in (200, 201), f"{path}: {code} {why}"

    with subtest("upload size limits: a tier's maxSize, else maxBlobSize"):
        # Over maxBlobSize: blossom-server's limit was raised to tier0's.
        expect(put(1, 1600000), 200)
        expect(put(2, 1600000), 413, "larger than your tier's limit of 1.5 MB")
        expect(put(1, 2100000), 413, "larger than your tier's limit of 2 MB")

    with subtest("reads pass straight through"):
        expect(put(2, 100), 200)
        sha = machine.succeed("sha256sum /tmp/blob | cut -c1-64").strip()
        hop1_blob = sha
        machine.succeed(f"curl -sf -o /dev/null http://localhost/{sha}")

    with subtest("fail closed when the gate is down"):
        machine.succeed("systemctl stop blossom-gate")
        code, _, _ = put(1, 100)
        assert code >= 500, code
        machine.succeed("systemctl start blossom-gate")
        machine.wait_for_open_port(3010)
        machine.wait_until_succeeds("journalctl -u blossom-gate --since -10s | grep -q 'snapshot loaded'")
        expect(put(1, 100), 200)

    with subtest("metrics"):
        m = machine.succeed("curl -sf http://127.0.0.1:3010/metrics")
        assert 'blossom_gate_tier_members{tier="hop1"} 1' in m, m
        assert "blossom_gate_snapshot_stale 0" in m, m

    with subtest("admin API only on localhost"):
        code = machine.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost/admin/api/blobs")
        assert code == "404", code
        code = machine.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost/ADMIN/api/blobs")
        assert code == "404", code
        code = machine.succeed("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/admin/api/blobs/" + "a" * 64)
        assert code == "401", code

    with subtest("prune: hop 2 blobs expire, the hop 2 key's avatar stays"):
        machine.succeed(
            f"nak event -q -k 0 -c '{{\"name\":\"three\",\"picture\":\"http://localhost/{avatar}.png\"}}' "
            f"--sec {sec(3)} ws://127.0.0.1:10547"
        )
        time.sleep(max(0, hop3_uploaded + 22 - time.time()))
        machine.succeed("systemctl start blossom-prune")
        plog = machine.succeed("journalctl -u blossom-prune")
        assert "hashes=1" in plog, plog
        def status(sha):
            return machine.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' http://localhost/{sha}").strip()
        assert status(expired) == "404", status(expired)
        assert status(avatar) == "200", status(avatar)
        assert status(hop1_blob) == "200", status(hop1_blob)

    with subtest("prune: deletes nothing when the relay is down"):
        machine.succeed("systemctl stop nak-relay")
        machine.fail("systemctl start blossom-prune")
  '';
}
