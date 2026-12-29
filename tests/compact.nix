# End to end: compact-strfry-database while a client keeps writing. The
# compact runs live and replays what was written meanwhile, so every event
# strfry acknowledged must survive the swap, replaceable events must keep
# only their newest version, and NIP-09 deletions must stay deleted.
# Retention (dry run) runs after it, through the same lock.
# Run: nix build .#checks.x86_64-linux.compact
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "compact";

  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [ pkgs.nak pkgs.jq ];
      services.nixRelay = {
        enable = true;
        relayName = "localhost";
        relayInfo = {
          pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
          contact = "test@localhost";
        };
        retention = {
          enable = true;
          # No write policy here, so retention needs the profile's tier names.
          settings = {
            snapshotFile = "";
            tiers = map (name: { inherit name; }) [ "members" "members-hop1" "trusted" "known" ];
          };
        };
      };
    };

  testScript = ''
    import json
    machine.wait_for_unit("strfry.service")
    machine.wait_for_open_port(8080)

    R = "ws://127.0.0.1:8080"
    sec = lambda n: f"{n:064x}"
    strfry = machine.succeed("systemctl show -p ExecStart strfry | grep -o '/nix/store/[^ ]*/bin/strfry --config=[^ ]*'").strip()

    # A stored base, so the compact has something to copy.
    machine.succeed(
      "for i in $(seq 300); do nak event --sec " + sec(2) + " -c \"base $i\" </dev/null; done > /tmp/base.jsonl"
      + f" && runuser -u strfry -- {strfry} import < /tmp/base.jsonl"
    )

    # The writer: notes, a profile (kind 0) update every 5th, and a note then
    # its deletion every 7th. It logs each event strfry acknowledged
    # ("success"), and goes on through the restart.
    writer = """
    i=0
    while [ ! -e /tmp/stop ]; do
      i=$((i+1))
      if [ $((i % 5)) = 0 ]; then
        args="-k 0 -c {\\"name\\":\\"v$i\\"}"
      else
        args="-c note-$i"
      fi
      ev=$(nak event --sec SEC $args RELAY </dev/null 2>/tmp/err) || true
      grep -q success /tmp/err && echo "$ev" >> /tmp/acked.jsonl
      if [ $((i % 7)) = 0 ]; then
        ev=$(nak event --sec SEC -c doomed-$i RELAY </dev/null 2>/tmp/err) || true
        if grep -q success /tmp/err; then
          id=$(echo "$ev" | jq -r .id)
          nak event --sec SEC -k 5 -e "$id" RELAY </dev/null 2>/tmp/err >/dev/null || true
          grep -q success /tmp/err && echo "$id" >> /tmp/deleted.ids
        fi
      fi
    done
    """.replace("SEC", sec(3)).replace("RELAY", R)
    machine.succeed("cat > /tmp/writer.sh <<'EOF'\n" + writer + "\nEOF")
    machine.succeed("systemd-run --unit writer -p Environment=PATH=/run/current-system/sw/bin bash /tmp/writer.sh")
    machine.wait_until_succeeds("test $(wc -l < /tmp/acked.jsonl) -ge 20", timeout=60)

    before = machine.succeed("systemctl show -p MainPID --value strfry").strip()
    machine.succeed("systemctl start compact-strfry-database.service")
    out = machine.succeed("journalctl -u compact-strfry-database --no-pager")
    print(out)
    assert "live round 1:" in out and "final round:" in out and "strfry was down" in out, out
    assert machine.succeed("systemctl show -p MainPID --value strfry").strip() != before, "strfry not restarted"
    machine.succeed("test ! -e /var/lib/strfry/compact")
    # Started by hand, not by retention: the record has no live bytes.
    rec = machine.succeed("cat /var/lib/strfry/compact-record").split()
    assert len(rec) == 5 and rec[3] == "-", rec

    # Keep writing for a moment after the swap, then stop.
    acked_at_swap = int(machine.succeed("wc -l < /tmp/acked.jsonl"))
    machine.wait_until_succeeds(f"test $(wc -l < /tmp/acked.jsonl) -ge {acked_at_swap + 10}", timeout=60)
    machine.succeed("touch /tmp/stop")
    machine.wait_until_fails("systemctl is-active writer", timeout=60)

    def ids(filt):
        out = machine.succeed(f"runuser -u strfry -- {strfry} scan '{filt}' 2>/dev/null")
        return [json.loads(l) for l in out.splitlines() if l.startswith("{")]

    stored = {e["id"] for e in ids('{}')}
    acked = [json.loads(l) for l in machine.succeed("cat /tmp/acked.jsonl").splitlines() if l.startswith("{")]
    notes = [e for e in acked if e["kind"] == 1]
    profiles = [e for e in acked if e["kind"] == 0]
    deleted = set(machine.succeed("cat /tmp/deleted.ids || true").split())
    print(f"acked {len(acked)} ({len(profiles)} profiles), deleted {len(deleted)}, stored {len(stored)}")
    assert len(deleted) > 0 and len(profiles) > 1, "the writer didn't exercise replacements and deletions"

    missing = [e["content"] for e in notes if e["id"] not in stored]
    assert not missing, f"acknowledged notes lost: {missing}"
    back = deleted & stored
    assert not back, f"deleted events came back: {back}"
    stored_profiles = ids('{"kinds":[0]}')
    newest = max(profiles, key=lambda e: (e["created_at"], e["id"]))
    assert [e["id"] for e in stored_profiles] == [newest["id"]], (stored_profiles, newest)
    assert len(ids('{"kinds":[1],"authors":["' + notes[0]["pubkey"] + '"]}')) >= len(notes) - len(deleted)

    # Retention takes the same lock, from inside its sandbox.
    machine.succeed("systemctl start strfry-retention.service")
    print(machine.succeed("journalctl -u strfry-retention --no-pager | tail -5"))

    # strfry still takes writes.
    machine.succeed(f"nak event --sec {sec(1)} -c 'after compact' {R} </dev/null")
    out = machine.succeed(f"nak req -k 1 -a $(nak key public {sec(1)}) {R} </dev/null 2>/dev/null")
    assert "after compact" in out, out
  '';
}
