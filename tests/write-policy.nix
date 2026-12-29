# End to end: strfry with strfry-policy as its write plugin, and relay-signals.
# No network: relay-signals finds signals in the relay's own database only.
# Run: nix build .#checks.x86_64-linux.write-policy
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "write-policy";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [ pkgs.nak ];
      services.nixRelay = {
        enable = true;
        relayName = "localhost";
        relayInfo = {
          pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
          contact = "test@localhost";
        };
        writePolicy = {
          enable = true;
          dryRun = false;
          metricsFile = "/var/lib/strfry-metrics/strfry-policy.prom";
          settings = {
            snapshotFile = "";
            # secret key 1 (its pubkey is fixed) is the community.
            allow."79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" = "members";
          };
          links = {
            indexers = [ ];
            zapRelays = [ ];
            metricsFile = "/var/lib/strfry-metrics/relay-signals.prom";
          };
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("strfry.service")
    machine.wait_for_unit("relay-signals.service")
    machine.wait_for_open_port(8080)
    machine.wait_until_succeeds("test -S /run/relay-signals/queue.sock")
    machine.wait_until_succeeds("test -f /var/lib/relay-signals/signals.txt")

    R = "ws://127.0.0.1:8080"
    sec = lambda n: f"{n:064x}"
    pub = lambda n: machine.succeed(f"nak key public {sec(n)}").strip()
    member = pub(1)

    def publish(n, args):
        return machine.succeed(f"nak event --sec {sec(n)} {args} {R} </dev/null 2>&1 || true")

    def stored(text):
        out = machine.succeed(f"nak req -k 1 {R} </dev/null 2>&1 || true")
        return text in out

    note = machine.succeed(f"nak event --sec {sec(1)} -c 'a note' {R} </dev/null 2>/dev/null | head -1")
    import json
    note_id = json.loads(note)["id"]
    reply = f"-e {note_id} -p {member}"

    # A stranger's reply with a link, no relay list anywhere: refused, and
    # still refused after the lookup.
    out = publish(2, f"{reply} -c 'Free ETH https://ai.example.cc/?ref=1'")
    print(out)
    assert "restricted: links in replies" in out, out
    machine.wait_until_succeeds("journalctl -u relay-signals | grep -q 'msg=lookup keys=1 found=0'")
    assert not stored("ai.example.cc")

    # Without a link it passes; so does an image.
    publish(2, f"{reply} -c 'nice note'")
    publish(2, f"{reply} -c 'https://cdn.example/pic.jpg'")
    assert stored("nice note") and stored("pic.jpg")

    # A stranger with a relay list: refused at first (the daily scan ran
    # before it existed), found by the lookup, and the retry passes.
    publish(3, "-k 10002 -t r=wss://example.org")
    out = publish(3, f"{reply} -c 'my article https://example.org/post'")
    assert "restricted: links in replies" in out, out
    machine.wait_until_succeeds(f"grep -q {pub(3)} /var/lib/relay-signals/signals.txt")
    # The plugin rereads the file every 5 s: retry like a client would.
    import time
    for attempt in range(15):
        out = publish(3, f"{reply} -c 'my article https://example.org/post'")
        if "restricted" not in out:
            break
        time.sleep(1)
    assert "restricted" not in out, out
    assert stored("my article")

    # Members post links freely.
    publish(1, "-c 'member link https://example.com/'")
    assert stored("member link")

    # Fan-out: a stranger replying into a 7th thread within the hour.
    for i in range(7):
        root = json.loads(machine.succeed(f"nak event --sec {sec(1)} -c 'thread {i}' {R} </dev/null 2>/dev/null | head -1"))["id"]
        out = publish(4, f"-e {root} -p {member} -c 'gm {i}, hope today treats you well'")
    assert "rate-limited: replies in too many threads" in out, out
    assert stored("gm 5,") and not stored("gm 6,")

    m = machine.wait_until_succeeds("cat /var/lib/strfry-metrics/strfry-policy.prom | grep link-unknown", timeout=40)
    m = machine.succeed("cat /var/lib/strfry-metrics/strfry-policy.prom")
    print(m)
    import re
    # One refusal for key 2, then key 3's until the plugin reread the file.
    found = re.search(r'reason="link-unknown",dry_run="0"\} (\d+)', m)
    assert found is not None, m
    refused = int(found.group(1))
    assert refused >= 2, m
    assert 'reason="fanout",dry_run="0"} 1' in m, m
    # Every refusal asked for a lookup; relay-signals looked each key up once.
    assert f'strfry_policy_lookups_total{{result="sent"}} {refused}' in m, m
    assert 'strfry_policy_lookups_total{result="dropped"} 0' in m, m
    machine.succeed("test $(journalctl -u relay-signals | grep -c 'msg=lookup ') -eq 2")
    # relay-signals' metrics, in the directory the module made.
    machine.wait_until_succeeds("test -s /var/lib/strfry-metrics/relay-signals.prom", timeout=40)
    # node_exporter runs as another user: both files must be world-readable.
    machine.succeed("test $(stat -c %a /var/lib/strfry-metrics/strfry-policy.prom) = 644")
    machine.succeed("test $(stat -c %a /var/lib/strfry-metrics/relay-signals.prom) = 644")
  '';
}
