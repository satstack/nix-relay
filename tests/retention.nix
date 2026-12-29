# End to end: retention against a live strfry. Old events go in through
# `strfry import` (the write policy would refuse backdated ones), then a run
# deletes by owner class and age while strfry keeps serving, then asks for
# a compact, which the unit's second step runs; a second pass is held back
# by minInterval.
# Run: nix build .#checks.x86_64-linux.retention
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "retention";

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
          links.enable = false;
          settings = {
            snapshotFile = "";
            # secret key 1 is a member; key 9 is denied.
            allow."79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" = "members";
            deny = [ "acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe" ];
          };
        };
        retention = {
          enable = true;
          dryRun = false;
          metricsFile = "/var/lib/strfry-metrics/retention.prom";
          # A test database is tiny, so any file is bloated and frees little.
          compact.minReclaim = "0";
          settings.classes = [
            {
              name = "members";
              who = [ "members" ];
              floor = "365d";
            }
            {
              name = "stranger-wraps";
              who = [ "stranger" ];
              kinds = [ 1059 ];
              cap = "3d";
            }
            {
              name = "strangers";
              cap = "1d";
            }
          ];
        };
      };
    };

  testScript = ''
    import json, time
    machine.wait_for_unit("strfry.service")
    machine.wait_for_open_port(8080)

    R = "ws://127.0.0.1:8080"
    sec = lambda n: f"{n:064x}"
    pub = lambda n: machine.succeed(f"nak key public {sec(n)}").strip()
    member = pub(1)
    assert pub(9) == "acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe", pub(9)
    strfry = machine.succeed("systemctl show -p ExecStart strfry | grep -o '/nix/store/[^ ]*/bin/strfry --config=[^ ]*'").strip()

    now = int(time.time())
    day = 86400
    events = {}
    def make(name, n, age, args=""):
        ev = json.loads(machine.succeed(f"nak event --sec {sec(n)} --ts {now - age} -c '{name}' {args} </dev/null"))
        events[name] = ev
        return json.dumps(ev)

    lines = [
        make("member old", 1, 400 * day),
        make("stranger fresh", 2, 3600),
        make("stranger old", 2, 2 * day),
        make("wrap to member", 3, 10 * day, f"-k 1059 -p {member}"),
        make("wrap to stranger young", 3, 2 * day, f"-k 1059 -p {pub(4)}"),
        make("wrap to stranger old", 3, 5 * day, f"-k 1059 -p {pub(4)}"),
        make("denied fresh", 9, 60),
    ]
    machine.succeed("printf '%s\\n' " + " ".join(f"'{l}'" for l in lines) + " > /tmp/events.jsonl")
    machine.succeed(f"runuser -u strfry -- {strfry} import < /tmp/events.jsonl")

    def stored():
        out = machine.succeed(f"nak req -k 1 -k 1059 {R} </dev/null 2>/dev/null || true")
        ids = {json.loads(l)["id"] for l in out.splitlines() if l.startswith("{")}
        return {name for name, ev in events.items() if ev["id"] in ids}

    assert stored() == set(events), stored()

    machine.succeed("systemctl start strfry-retention.service")
    print(machine.succeed("journalctl -u strfry-retention --no-pager"))

    kept = stored()
    want = {"member old", "stranger fresh", "wrap to member", "wrap to stranger young"}
    assert kept == want, f"kept {kept}, want {want}"

    m = machine.succeed("cat /var/lib/strfry-metrics/retention.prom")
    print(m)
    assert 'retention_class_deleted_events{class="strangers"} 1' in m, m
    assert 'retention_class_deleted_events{class="stranger-wraps"} 1' in m, m
    assert 'retention_class_deleted_events{class="deny"} 1' in m, m
    assert "retention_dry_run 0" in m, m
    assert "retention_delete_failed 0" in m, m
    machine.succeed("test $(stat -c %a /var/lib/strfry-metrics/retention.prom) = 644")

    # The pass asked for a compact and the unit's second step ran it.
    assert "retention_compact_requested 1" in m, m
    out = machine.succeed("journalctl -u compact-strfry-database --no-pager")
    assert "strfry was down" in out, out
    machine.succeed("test ! -e /var/lib/strfry/compact-request")
    rec = machine.succeed("cat /var/lib/strfry/compact-record").split()
    print("compact record", rec)
    assert len(rec) == 5 and all(f.isdigit() for f in rec), rec
    assert machine.succeed("systemctl is-enabled compact-strfry-database.timer || true").strip() != "enabled"
    assert stored() == want, stored()

    # A second pass reads the record and waits out minInterval (20h).
    machine.succeed("systemctl start strfry-retention.service")
    out = machine.succeed("journalctl -u strfry-retention --no-pager")
    assert "under minInterval" in out, out
    m = machine.succeed("cat /var/lib/strfry-metrics/retention.prom")
    assert "retention_compact_requested 0" in m, m
    assert "retention_last_compact_timestamp_seconds" in m, m

    # strfry still takes writes after the deletes.
    machine.succeed(f"nak event --sec {sec(1)} -c 'after retention' {R} </dev/null")
    out = machine.succeed(f"nak req -k 1 {R} </dev/null 2>/dev/null")
    assert "after retention" in out, out
  '';
}
