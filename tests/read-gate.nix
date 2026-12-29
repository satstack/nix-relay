# End to end: Caddy → read-gate → strfry, with nak as the client. Metering is
# paid for with tokens of a real cdk-mintd, whose Lightning is a fake.
# Run: nix build .#checks.x86_64-linux.read-gate
{ pkgs, nixosModule }:
pkgs.testers.runNixOSTest {
  name = "read-gate";

  nodes.machine =
    { pkgs, ... }:
    let
      mintConfig = pkgs.writeText "mint.toml" ''
        [info]
        url = "http://127.0.0.1:3338"
        listen_host = "127.0.0.1"
        listen_port = 3338
        mnemonic = "env:CDK_MINTD_MNEMONIC"
        [database]
        engine = "sqlite"
        [payment_backend]
        backend = "fakewallet"
        [fake_wallet]
        supported_units = ["sat"]
        fee_percent = 0.0
        reserve_fee_min = 0
        min_delay_time = 0
        max_delay_time = 0
      '';
    in
    {
      imports = [ nixosModule ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [
        pkgs.nak
        pkgs.curl
        pkgs.cashu-cdk
        pkgs.websocat
      ];
      systemd.services.mint = {
        wantedBy = [ "multi-user.target" ];
        environment.CDK_MINTD_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        path = [ pkgs.cashu-cdk ];
        preStart = "cdk-mintd --work-dir /var/lib/mint config init --new-mint --file ${mintConfig}";
        script = "exec cdk-mintd --work-dir /var/lib/mint";
        serviceConfig = {
          DynamicUser = true;
          StateDirectory = "mint";
        };
      };
      services.caddy = {
        enable = true;
        globalConfig = "auto_https off";
      };
      services.nixRelay = {
        enable = true;
        relayName = "localhost";
        virtualHosts = [ "http://localhost" ];
        relayInfo = {
          pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
          contact = "test@localhost";
        };
        readGate = {
          enable = true;
          dryRun = false;
          # Small enough for the paging check at the end; the steps before it
          # take about 1 KB of unscoped stored events.
          bulk = {
            burstBytes = 6000;
            perMinuteBytes = 60;
          };
          # A sat buys about ten kind 25050 events (~400 bytes a frame).
          metered = {
            enable = true;
            dryRun = false;
            mint = "http://127.0.0.1:3338";
            bytesPerSat = 4096;
          };
          shed.enable = true;
          # Filled in the last step; the ones before it stay well below.
          connections = {
            max = 14;
            reserve = 4;
          };
          # Not there at boot: the gate must start without it and load it
          # when it appears (the last step).
          snapshotFile = "/var/lib/wot/wot.tsv";
          pollInterval = "1s";
          # secret key 1 (its pubkey is fixed).
          allow."79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" = "members";
          # Enforcing; nak connects to it directly, as tor would.
          tor = {
            enable = true;
            onionHosts = [ "test.onion" ];
            dryRun = false;
          };
        };
        # The page itself is in tests/relay-web.nix.
        web.metering.url = "http://localhost/metering";
      };
    };

  testScript = ''
    import json

    machine.wait_for_unit("strfry.service")
    machine.wait_for_unit("read-gate.service")
    machine.wait_for_unit("caddy.service")
    machine.wait_for_open_port(80)
    machine.wait_for_open_port(8081)
    machine.wait_for_open_port(8082)
    machine.wait_for_open_port(3338)

    R = "ws://localhost"
    sec1 = f"{1:064x}"
    sec2 = f"{2:064x}"

    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    assert "read_gate_snapshot_loaded 0" in m, m

    # NIP-11 passes through to strfry.
    machine.succeed("curl -sf -H 'Accept: application/nostr+json' http://localhost/ | grep -q max_message_length")

    machine.succeed(f"nak event -c stored --sec {sec1} {R} </dev/null")

    # Stored events pass through.
    out = machine.succeed(f"nak req -k 1 -a 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 {R} </dev/null 2>&1")
    assert "stored" in out, out

    # Anonymous REQ for every kind: refused at once with CLOSED auth-required.
    out = machine.succeed(f"timeout 5 nak req --stream {R} </dev/null 2>&1 || true")
    print(out)
    assert "auth-required: reading every kind at once needs AUTH" in out, out

    # Kind-filtered: kept, and counted.
    machine.succeed(f"(sleep 2; nak event -c live-kinds {R} </dev/null) >/dev/null 2>&1 &")
    out = machine.succeed(f"timeout 5 nak req -k 1 --stream {R} </dev/null 2>&1 || true")
    assert "live-kinds" in out and "CLOSED" not in out, out

    # Scoped: stays live and gets the event published after it.
    machine.succeed(f"(sleep 2; nak event -c live-scoped -t t=x {R} </dev/null) >/dev/null 2>&1 &")
    out = machine.succeed(f"timeout 5 nak req -k 1 -t t=x --stream {R} </dev/null 2>&1 || true")
    assert "live-scoped" in out and "CLOSED" not in out, out

    # A member AUTHs when asked and keeps the firehose.
    machine.succeed(f"(sleep 3; nak event -c live-member {R} </dev/null) >/dev/null 2>&1 &")
    out = machine.succeed(f"timeout 6 nak req --stream --auth --sec {sec1} {R} </dev/null 2>&1 || true")
    print(out)
    assert "live-member" in out, out

    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    print(m)
    # Refused: the anonymous REQ, and the member's first, before AUTH.
    assert 'read_gate_anonymous_all_refused_total 2' in m, m
    assert 'read_gate_firehoses_total{class="anonymous",scope="kinds",outcome="kept"} 1' in m, m
    assert 'read_gate_firehoses_total{class="members",scope="all",outcome="kept"} 1' in m, m
    assert 'read_gate_auth_total{result="ok"} 1' in m, m

    # A crawler pages through history: the bulk budget ends it with CLOSED
    # rate-limited partway, then refuses the next unscoped REQ outright. The
    # member is exempt.
    machine.succeed(f"for i in $(seq 30); do nak event -c page-$i --sec {sec1} {R}; done </dev/null >/dev/null 2>&1")
    until = machine.succeed("sleep 1; date +%s").strip()
    machine.succeed("sleep 1")
    # nak prints CLOSED reasons only for a refused REQ: count events.
    out = machine.succeed(f"nak req -k 1 -u {until} -l 500 {R} </dev/null 2>&1 || true")
    print(out)
    assert 0 < out.count("page-") < 30, out
    out = machine.succeed(f"nak req -k 1 {R} </dev/null 2>&1 || true")
    assert out.count('"kind":1') == 0, out
    out = machine.succeed(f"nak req -k 1 -u {until} -l 500 --auth --sec {sec1} {R} </dev/null 2>&1 || true")
    assert out.count("page-") == 30, out
    machine.succeed("journalctl -u read-gate | grep -q 'msg=bulk .*scope=historic'")
    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    print(m)
    assert 'read_gate_bulk_refused_total{class="anonymous",scope="historic",at="stream"} 1' in m, m
    assert 'read_gate_bulk_refused_total{class="anonymous",scope="kinds",at="req"} 1' in m, m

    # Kind 25050 is metered. Publishing it is free; an unpaid reader is told
    # how to pay once, then refused bare. A mixed subscription goes on.
    def room(verbs, secs):
        """What a websocket gets in secs, after sending verbs."""
        sent = "; ".join(f"echo '{json.dumps(v)}'" for v in verbs)
        out = machine.succeed(f"({sent}; sleep {secs}) | websocat {R}")
        msgs = [json.loads(l) for l in out.splitlines()]
        print(msgs)
        return [m for m in msgs if m[0] != "AUTH"]

    def pings(first, last, after):
        machine.succeed(
            f"(sleep {after}; for i in $(seq {first} {last}); do nak event -k 25050 -t t=room -c ping-$i --sec {sec1} {R}; done) </dev/null >/dev/null 2>&1 &"
        )

    def req(sub, *kinds):
        return ["REQ", sub, {"kinds": list(kinds), "#t": ["room"]}]

    def got(msgs):
        return [m[2]["content"] for m in msgs if m[0] == "EVENT"]

    pings(1, 1, 0)
    machine.succeed("sleep 1")
    terms = "blocked: kinds 25050, 21421 and 29333 are metered here, 1 sat per 4 KiB: http://localhost/metering"
    msgs = room([req("a", 25050), req("b", 25050), req("c", 1, 25050)], 1)
    assert msgs == [["CLOSED", "a", terms], ["CLOSED", "b", "blocked: metered kind"], ["EOSE", "c"]], msgs

    # A wallet buys tokens from the mint and pays with one.
    wallet = "timeout 60 cdk-cli -n --work-dir /root/wallet"
    machine.succeed(f"mkdir -p /root/wallet /root/operator && {wallet} mint http://127.0.0.1:3338 8")
    token = machine.succeed(f"{wallet} send -a 1 --mint-url http://127.0.0.1:3338").strip().splitlines()[-1]
    assert token.startswith("cashuB"), token
    pings(2, 5, 2)
    msgs = room([["PAY"], ["PAY", token], req("a", 25050)], 5)
    price = ["cashu", "1", "sat", "http://127.0.0.1:3338"]
    assert msgs[0] == ["PAY-TERMS", {"kinds": [25050, 21421, 29333], "metric": "bytes", "step_size": 4096, "price_per_step": price, "left": 0}], msgs
    assert msgs[1] == ["PAY-OK", {"allotment": 4096, "left": 4096}], msgs
    assert got(msgs) == [f"ping-{i}" for i in range(1, 6)], msgs

    # What is left outlives the connection and a restart of read-gate, and
    # then runs out: told how to pay, as this connection wasn't yet.
    machine.succeed("systemctl restart read-gate.service")
    machine.wait_for_open_port(8081)
    pings(6, 20, 2)
    msgs = room([["PAY", token], req("a", 25050)], 6)
    assert msgs[0][0] == "PAY-OK" and 0 < msgs[0][1]["left"] < 4096 - 5 * 300, msgs
    assert msgs[-1] == ["CLOSED", "a", terms], msgs
    assert 5 < len(got(msgs)) < 15, msgs
    # The mint calls it spent now, as it does any token that was.
    msgs = room([["PAY", token]], 2)
    assert msgs[0][1]["code"] == "payment-error-token-spent", msgs

    # The operator collects the sat with a wallet of their own.
    state = "/var/lib/private/read-gate"
    assert machine.succeed(f"stat -c %a {state} {state}/tokens.txt").split() == ["700", "600"]
    machine.succeed(f"timeout 60 cdk-cli -n --work-dir /root/operator receive --allow-untrusted $(cat {state}/tokens.txt)")
    out = machine.succeed("timeout 60 cdk-cli -n --work-dir /root/operator balance")
    assert "http://127.0.0.1:3338 1 sat" in out, out
    journal = machine.succeed("journalctl -u read-gate")
    assert "msg=payment result=ok sats=1 bytes=4096" in journal and "cashuB" not in journal, journal

    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    print(m)
    assert 'read_gate_metered_dry_run 0' in m, m
    assert 'read_gate_metered_payments_total{result="resumed"} 1' in m, m
    assert 'read_gate_metered_payments_total{result="payment-error-token-spent"} 1' in m, m
    assert 'read_gate_metered_events_total{class="anonymous",kind="25050",phase="live",outcome="paid"}' in m, m
    assert 'read_gate_metered_refused_total{class="anonymous",kind="25050",at="stream"} 1' in m, m
    assert 'read_gate_metered_credits 0' in m, m
    # Shedding is on, but nobody is behind (the overload is in shed_test.go).
    assert 'read_gate_shed_queue_bytes 65536' in m, m
    assert 'read_gate_shed_events_total{' not in m, m

    # The snapshot arrives: key 2, a stranger so far, becomes a member (hop 0)
    # without a restart.
    pk2 = machine.succeed(f"nak key public {sec2}").strip()
    machine.succeed(
        "install -d -m 755 /var/lib/wot && printf '%b\\n' '# frenometer wot v1' "
        "'pubkey\\thop\\tstatus\\tfollowers\\thop1_followers\\tppr\\trank' "
        f"'{pk2}\\t0\\tactive\\t0\\t0\\t1\\t1' > /var/lib/wot/wot.tmp "
        "&& chmod 644 /var/lib/wot/wot.tmp && mv /var/lib/wot/wot.tmp /var/lib/wot/wot.tsv"
    )
    machine.wait_until_succeeds("curl -sf http://127.0.0.1:9472/metrics | grep -q '^read_gate_snapshot_loaded 1'", timeout=30)
    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    assert 'read_gate_tier_members{tier="members"} 1' in m, m
    machine.succeed(f"(sleep 3; nak event -c live-member2 {R} </dev/null) >/dev/null 2>&1 &")
    out = machine.succeed(f"timeout 6 nak req --stream --auth --sec {sec2} {R} </dev/null 2>&1 || true")
    assert "live-member2" in out, out
    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    assert 'read_gate_firehoses_total{class="members",scope="all",outcome="kept"} 1' in m, m

    # Tor listener: every read needs AUTH, a stranger's will do. nak signs
    # for the URL it dialled (localhost), which is one of the relay's hosts.
    T = "ws://localhost:8082"
    pk1 = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    out = machine.succeed(f"nak req -k 1 -a {pk1} {T} </dev/null 2>&1 || true")
    print(out)
    assert "auth-required: reading this relay over Tor needs AUTH" in out, out
    out = machine.succeed(f"nak req -k 1 -a {pk1} --auth --sec {3:064x} {T} </dev/null 2>&1 || true")
    print(out)
    assert "stored" in out, out
    # NIP-11 passes through, a forged real-IP header and all.
    machine.succeed("curl -sf -H 'X-Real-IP: 192.0.2.9' -H 'Accept: application/nostr+json' http://localhost:8082/ | grep -q max_message_length")
    machine.wait_until_succeeds("curl -sf http://127.0.0.1:9472/metrics | grep -q '^read_gate_tor_sessions_total{auth=\"later\"} 1'", timeout=10)
    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    print(m)
    assert 'read_gate_tor_sessions_total{auth="never"} 1' in m, m
    assert 'read_gate_tor_auth_total{result="ok"} 1' in m, m
    assert 'read_gate_tor_refused_total{class="anonymous",scope="scoped"} 2' in m, m
    assert 'read_gate_auth_required_connections_total{listener="tor",answered="yes"} 1' in m, m
    machine.succeed("journalctl -u read-gate | grep -q 'msg=tor auth=later'")

    # Ten outsiders fill their part of the connection cap. The next anonymous
    # client can't read; a member AUTHs and can.
    machine.succeed(f"for i in $(seq 10); do nak req -k 1 -t t=hold --stream {R} </dev/null >/dev/null 2>&1 & done")
    machine.wait_until_succeeds("curl -sf http://127.0.0.1:9472/metrics | grep -qx 'read_gate_connection_slots{state=\"outsider\"} 10'", timeout=20)
    out = machine.succeed(f"nak req -k 1 -a {pk1} {R} </dev/null 2>&1 || true")
    print(out)
    assert "auth-required: this relay is full" in out and "stored" not in out, out
    out = machine.succeed(f"nak req -k 1 -a {pk1} --auth --sec {sec1} {R} </dev/null 2>&1 || true")
    print(out)
    assert "stored" in out, out
    m = machine.succeed("curl -sf http://127.0.0.1:9472/metrics")
    assert 'read_gate_connections_max{who="outsiders"} 10' in m, m
    assert 'read_gate_probation_total{outcome="tiered"} 1' in m, m
    # NIP-11 isn't a connection.
    machine.succeed("curl -sf -H 'Accept: application/nostr+json' http://localhost/ | grep -q max_message_length")
    # With the reserve taken too, the handshake is refused.
    machine.succeed(f"for i in $(seq 4); do nak req -k 1 -t t=hold --stream --auth --sec {sec1} {R} </dev/null >/dev/null 2>&1 & done")
    machine.wait_until_succeeds("curl -sf http://127.0.0.1:9472/metrics | grep -qx 'read_gate_connection_slots{state=\"tiered\"} 4'", timeout=20)
    code = machine.succeed(
        "curl -s -o /dev/null -w '%{http_code}' --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' "
        "-H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' http://localhost/"
    ).strip()
    assert code == "503", code
    machine.succeed("journalctl -u read-gate | grep -q 'connections full'")

    assert machine.succeed("systemctl show -p NRestarts --value read-gate.service").strip() == "0"
  '';
}
