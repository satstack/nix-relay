# End to end: Caddy routes page requests to relay-web, and websockets and
# NIP-11 to read-gate/strfry as before. relay-web shows the admin's profile
# as soon as it reaches the relay. /status reads the local Prometheus, which
# the module has scrape read-gate. /policies is generated from the write
# policy's, read-gate's and retention's settings. /wot looks keys up in a
# snapshot with a column and a status the readers don't know.
# Run: nix build .#checks.x86_64-linux.relay-web
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "relay-web";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [
        pkgs.nak
        pkgs.curl
        pkgs.websocat
      ];
      services.caddy = {
        enable = true;
        globalConfig = "auto_https off";
      };
      services.nixRelay = {
        enable = true;
        relayName = "localhost";
        prometheus.enable = true;
        virtualHosts = [ "http://localhost" ];
        relayInfo = {
          name = "Test Relay";
          description = "A relay for the relay-web test";
          # secret key 1
          pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
          contact = "admin@localhost.test";
        };
        readGate = {
          enable = true;
          tor = {
            enable = true;
            onionHosts = [ "testonionaddress.onion" ];
          };
          # Charging, so /metering is there. Nobody pays, so the mint is
          # never asked.
          metered = {
            enable = true;
            dryRun = false;
          };
          snapshotFile = "/var/lib/wot/wot.tsv";
        };
        # On trial (their dryRun defaults), for the /policies page.
        writePolicy = {
          enable = true;
          settings = {
            snapshotFile = "/var/lib/wot/wot.tsv";
            # Secret keys 5 and 6.
            allow."2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4" = "trusted";
            deny = [ "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556" ];
          };
          links.enable = false;
        };
        retention.enable = true;
        # Beside the relay, for its quota in a lookup and its links to /wot.
        blossom = {
          enable = true;
          domain = "http://blossom.localhost";
          gate = {
            enable = true;
            snapshotFile = "/var/lib/wot/wot.tsv";
          };
        };
        web = {
          enable = true;
          policies.intro = pkgs.writeText "terms.md" "## Terms\n\nTakedowns: **admin@localhost.test**.\n";
          theme = {
            accent = "#10b981";
            accent2 = "#0ea5e9";
          };
          admin = {
            notice = "Maintenance on **Sunday**.";
            support.lightning = "tips@localhost.test";
          };
          apps = [
            {
              name = "Example App";
              url = "https://app.example.com";
              description = "An app tile from the config";
            }
          ];
          # Secret key 2's issues. Home stays the info page here, so the checks
          # above keep testing it; the Go tests cover a publication home.
          publications.lastweek = {
            title = "Last Week";
            author = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
            dPrefix = "last-week-";
            podcast = true;
          };
          pages = [
            {
              path = "/about";
              title = "About";
              file = pkgs.writeText "about.md" "# About us\n\nRun <script>alert(1)</script> by **test**.\n";
            }
          ];
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("strfry.service")
    machine.wait_for_unit("read-gate.service")
    machine.wait_for_unit("relay-web.service")
    machine.wait_for_unit("caddy.service")
    machine.wait_for_open_port(80)
    machine.wait_for_open_port(8090)

    sec1 = "0000000000000000000000000000000000000000000000000000000000000001"
    npub1 = machine.succeed("nak encode npub 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").strip()

    with subtest("NIP-11 still comes from strfry through Caddy"):
        out = machine.succeed("curl -sf -H 'Accept: application/nostr+json' http://localhost/")
        assert "max_message_length" in out and "Test Relay" in out, out

    with subtest("the page comes from relay-web, with NIP-11 details"):
        machine.wait_until_succeeds("curl -sf http://localhost/ | grep -q 'A relay for the relay-web test'", timeout=30)
        page = machine.succeed("curl -sf http://localhost/")
        for want in [
            '<html lang="en" class="dark">',
            "ws://localhost",
            "ws://testonionaddress.onion",
            "Maintenance on <strong>Sunday</strong>",
            'href="mailto:admin@localhost.test"',
            'href="lightning:tips@localhost.test"',
            "Example App",
            'href="/about"',
            npub1,
            "strfry",
        ]:
            assert want in page, f"page lacks {want!r}"

    with subtest("websockets still reach the relay through Caddy and read-gate"):
        machine.succeed(
            f"nak event --sec {sec1} -k 0 -c '{{\"name\":\"Test Admin\",\"nip05\":\"admin@localhost.test\"}}' ws://localhost </dev/null"
        )
        out = machine.succeed("nak req -k 0 ws://localhost </dev/null 2>/dev/null")
        assert "Test Admin" in out, out

    with subtest("the admin's new profile shows without a restart"):
        machine.wait_until_succeeds("curl -sf http://localhost/ | grep -q 'Test Admin'", timeout=30)

    with subtest("theme cookie and toggle"):
        out = machine.succeed("curl -sf -b theme=light http://localhost/")
        assert 'class="dark"' not in out
        hdrs = machine.succeed("curl -s -o /dev/null -D - -d mode=light -d back=/about http://localhost/theme")
        assert "303" in hdrs.splitlines()[0], hdrs
        assert "location: /about" in hdrs.lower(), hdrs
        assert "set-cookie: theme=light" in hdrs.lower(), hdrs

    with subtest("assets: accents from config, compressed, cached"):
        page = machine.succeed("curl -sf http://localhost/")
        import re
        def asset(name):
            m = re.search(r'href="(/assets/' + name + r'\?v=[0-9a-f]+)"', page)
            assert m is not None, f"no versioned {name} link"
            return m.group(1)
        theme = asset(r"theme\.css")
        css = asset(r"app\.css")
        out = machine.succeed(f"curl -sf 'http://localhost{theme}'")
        assert "--accent:#10b981;--accent2:#0ea5e9" in out, out
        hdrs = machine.succeed(f"curl -sf -o /dev/null -D - -H 'Accept-Encoding: gzip' 'http://localhost{css}'").lower()
        assert "content-encoding: gzip" in hdrs, hdrs
        assert "immutable" in hdrs, hdrs
        size = int(machine.succeed(f"curl -sf 'http://localhost{css}' | wc -c"))
        assert size > 5000, f"app.css is {size} bytes: Tailwind output missing"

    with subtest("markdown page, apps, 404"):
        out = machine.succeed("curl -sf http://localhost/about")
        assert "<h1>About us</h1>" in out and "<strong>test</strong>" in out, out
        assert "<script>alert" not in out, out
        assert "Example App" in machine.succeed("curl -sf http://localhost/apps")
        assert machine.succeed("curl -s -o /dev/null -w '%{http_code}' http://localhost/nope").strip() == "404"

    with subtest("strfry's /metrics still reach strfry, for an outside Prometheus"):
        out = machine.succeed("curl -sf http://localhost/metrics")
        assert "nostr_client_messages_total" in out, out[:500]

    with subtest("status page, and the read-gate scrape job it reads"):
        page = machine.succeed("curl -sf http://localhost/status")
        assert 'href="/status"' in page and "<h1" in page and "Status" in page, page[:500]
        machine.wait_until_succeeds(
            "curl -sf 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22read-gate%22%7D' | grep -q '\"value\":\\[[0-9.]*,\"1\"\\]'",
            timeout=120,
        )

    with subtest("policies page, generated from the modules' settings"):
        page = machine.succeed("curl -sf http://localhost/policies")
        for want in [
            'href="/policies"',
            "<h2>Terms</h2>",
            "Takedowns: <strong>",  # GFM links the address inside
            'id="writes"', "The write policy is on trial",
            "members-hop1", "120 a minute", "bursts of 600", "256 kB",
            'id="rule-duplicate"', 'id="rule-fanout"',
            "Ephemeral events of kinds 20000–29999",
            'id="reads"', "16 MiB at once, refilled at 1 MiB a minute",
            "Over the onion address every read needs authentication.",
            'id="rule-metered"', "21421 (OpenTune Connect)", "costs 1 sat per 64 MiB", 'href="/metering"',
            'id="retention"', "Retention is on trial", "indexes included: about 1.2 GB of events",
        ]:
            assert want in page, f"policies page lacks {want!r}"
        # links.enable = false: no rule for links.
        assert 'id="rule-link-unknown"' not in page, page

    with subtest("metering page, and read-gate's refusals link to it"):
        page = machine.succeed("curl -sf http://localhost/metering")
        for want in ["1 sat per 64 MiB", "WebRTC Signaling", "https://mint.minibits.cash/Bitcoin", "websocat ws://localhost", "cashuB"]:
            assert want in page, f"metering page lacks {want!r}"
        out = machine.succeed("""(echo '["REQ","a",{"kinds":[25050]}]'; sleep 1) | websocat ws://localhost""")
        assert "blocked: kinds 25050, 21421 and 29333 are metered here, 1 sat per 64 MiB: http://localhost/metering" in out, out

    with subtest("web of trust lookup: before the snapshot, then after"):
        def look(key):
            return machine.succeed(f"curl -sf 'http://localhost/wot?key={key}'")
        key3 = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
        key4 = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
        allowed = "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
        denied = "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556"
        assert "loaded its web of trust yet" in look(key3)
        assert "The operator trusts this key." in look(allowed)
        assert "The operator has blocked this key." in look(denied)

        rows = [f"{key3}\\t2\\tactive\\t7\\t3\\t0.1\\tfollowed", f"{key4}\\t1\\tnovel\\t1\\t1\\t0.1\\tpaid"]
        machine.succeed(
            "mkdir -p /var/lib/wot && printf '%b\\n' '# frenometer wot v1' '# generated 2026-12-18T19:25:14Z' "
            "'pubkey\\thop\\tstatus\\tfollowers\\thop1_followers\\tppr\\treason' "
            + " ".join(f"'{r}'" for r in rows)
            + " > /var/lib/wot/tmp && chmod 644 /var/lib/wot/tmp && mv /var/lib/wot/tmp /var/lib/wot/wot.tsv"
        )
        machine.wait_until_succeeds(f"curl -sf 'http://localhost/wot?key={key3}' | grep -q 'In the web of trust'", timeout=60)
        page = look(key3)
        for want in ['href="/wot"', "3 people the operator follows follow this key.", "trusted</strong>",
                     'href="http://blossom.localhost"', "1 GB", "21 MB", "Images, video, audio",
                     "30 a minute, bursts of 120", "Kept open", "At least 90 days", "Dec 18, 2026", "about once a quarter"]:
            assert want in page, f"lookup lacks {want!r}"
        # A status no tier names gives no tier, though hop 1 has one.
        page = look(key4)
        assert "The operator follows this key." in page and "It has no tier" in page, page
        # On the write policy's allow list, not on read-gate's.
        page = look(allowed)
        assert "trusted</strong>" in page and "Shared per address" in page, page
        assert "upload. Downloads are open to anyone." in page, page
        assert "nobody in it followed this key" in look("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
        assert machine.succeed("curl -s -o /dev/null -w '%{http_code}' 'http://localhost/wot?key=bob'").strip() == "400"
        stats = machine.succeed("curl -sf http://localhost/wot")
        assert denied not in stats and allowed not in stats, stats

    with subtest("refusals and Blossom's landing page link to the lookup"):
        import base64, time
        page = machine.succeed("curl -sf http://blossom.localhost/")
        assert 'href="http://localhost/wot"' in page, page
        # Secret key 9: outside the web of trust.
        ev = machine.succeed(
            f"nak event -q -k 24242 -c upload -t t=upload -t expiration={int(time.time()) + 600} --sec {9:064x}"
        ).strip()
        auth = base64.b64encode(ev.encode()).decode()
        machine.wait_until_succeeds("journalctl -u blossom-gate | grep -q 'snapshot loaded'")
        out = machine.succeed(
            f"curl -s -X PUT -H 'Authorization: Nostr {auth}' -H 'Content-Type: image/png' --data-binary hello http://blossom.localhost/upload"
        )
        assert out.strip() == "pubkey not in this server's web of trust; look up your key at http://localhost/wot", out
        # The write policy and read-gate are on trial and refuse nothing, so
        # look in the configs they run on.
        for name in ["strfry-policy-checked.json", "read-gate-checked.json"]:
            path = machine.succeed(f"pgrep -af {name} | grep -o '/nix/store/[^ ]*{name}' | head -1").strip()
            machine.succeed(f"grep -q '\"lookupUrl\": *\"http://localhost/wot\"' {path}")

    with subtest("read-gate loads the same snapshot"):
        machine.wait_until_succeeds("curl -sf http://127.0.0.1:9472/metrics | grep -qx 'read_gate_snapshot_entries 2'", timeout=60)

    with subtest("publication: issues published to the relay show at once"):
        sec2 = "0000000000000000000000000000000000000000000000000000000000000002"
        audio = "https://blossom.example/" + "ab" * 32 + ".mp3"
        machine.succeed(
            f"nak event --sec {sec2} -k 10154 -t title='Last Week' -t description='A weekly test show' "
            f"-t i=podcast:guid:d97a7544-4db2-5c93-b730-844f46040238 ws://localhost </dev/null"
        )
        machine.succeed(
            f"nak event --sec {sec2} -k 30023 -t d=last-week-2026-W50 -t title='First issue' -t summary='Opening words' "
            f"-t published_at=1797206400 -t i=podcast:item:guid:5b67859a-c1bc-50b3-a46c-c76530d110a0 "
            f"-t 'imeta=url {audio};m audio/mpeg;size 1234;duration 90' "
            f"-c $'*A byline*\\n\\nListen: [audio]({audio})\\n\\n## Section\\n\\nSee nostr:npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg <script>alert(1)</script>' "
            f"ws://localhost </dev/null"
        )
        machine.wait_until_succeeds("curl -sf http://localhost/lastweek/ | grep -q 'First issue'", timeout=30)
        page = machine.succeed("curl -sf http://localhost/lastweek/2026-W50/")
        for want in ["First issue", "A byline", '<h2 id="section">', f'src="{audio}"',
                     'href="https://njump.me/npub10elf', 'href="https://njump.me/naddr1']:
            assert want in page, f"issue page lacks {want!r}"
        assert "<script>alert" not in page and "Listen:" not in page, page
        assert 'href="/lastweek/"' in machine.succeed("curl -sf http://localhost/")
        hdrs = machine.succeed("curl -s -o /dev/null -D - http://localhost/lastweek/2026-W50/").lower()
        assert "media-src https:" in hdrs, hdrs

    with subtest("publication: podcast and blog feeds"):
        feed = machine.succeed("curl -sf http://localhost/lastweek/podcast.xml")
        for want in ["<podcast:guid>d97a7544-4db2-5c93-b730-844f46040238</podcast:guid>",
                     '<guid isPermaLink="false">5b67859a-c1bc-50b3-a46c-c76530d110a0</guid>',
                     f'<enclosure url="{audio}" length="1234" type="audio/mpeg">',
                     "<itunes:duration>90</itunes:duration>",
                     '<atom:link href="http://localhost/lastweek/podcast.xml"']:
            assert want in feed, f"podcast.xml lacks {want!r}:\n{feed}"
        blog = machine.succeed("curl -sf http://localhost/lastweek/feed.xml")
        assert "http://localhost/lastweek/2026-W50/" in blog, blog

    with subtest("publication: a kind 5 takes the issue down"):
        machine.succeed(
            f"nak event --sec {sec2} -k 5 -t a=30023:c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5:last-week-2026-W50 ws://localhost </dev/null"
        )
        machine.wait_until_succeeds(
            "test $(curl -s -o /dev/null -w '%{http_code}' http://localhost/lastweek/2026-W50/) = 404", timeout=30
        )

    with subtest("security headers"):
        hdrs = machine.succeed("curl -s -o /dev/null -D - http://localhost/").lower()
        assert "content-security-policy: default-src 'self'" in hdrs, hdrs
        assert "x-content-type-options: nosniff" in hdrs, hdrs
  '';
}
