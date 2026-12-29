# read-gate: the read-side websocket proxy in front of strfry (docs/read-gate.md).
#
# With `readGate.enable`, the relay's Caddy site sends its traffic to read-gate
# instead of strfry. read-gate challenges every connection for NIP-42 AUTH and
# ends live subscriptions to every kind (the greediest firehoses) at EOSE,
# except for AUTHed keys of tiers with `firehose = true`. Kind-filtered
# firehoses are only counted. Unscoped reads of stored events (crawlers) draw
# on a byte budget per address, except for tiers with `bulk = true`, and
# anonymous REQs for every kind are refused outright. NIP-11
# and everything else passes through. With `tor.enable`, a second listener
# for the onion service, where every read needs AUTH. With `metered.enable`,
# readers outside the tiers pay for some kinds (25050, 21421, 29333) with ecash
# (docs/ecash.md). With `shed.enable`,
# live ephemeral events are dropped for clients that are behind on them. With
# `connections.max`, open connections are capped, with some kept for the tiers.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixRelay;
  gate = cfg.readGate;
  hosts = if cfg.virtualHosts == [ ] then [ cfg.relayName ] else cfg.virtualHosts;

  gateConfig = pkgs.writeText "read-gate.json" (
    builtins.toJSON {
      listen = "127.0.0.1:${toString gate.port}";
      metricsListen = if gate.metricsPort == null then "" else "127.0.0.1:${toString gate.metricsPort}";
      upstream = "ws://127.0.0.1:${toString cfg.port}";
      inherit hosts;
      realIpHeader = cfg.realIpHeader;
      # strfry's websocket limit, which follows the write policy's largest
      # maxSize (write-policy.nix).
      maxMessage = config.services.strfry.settings.relay.maxWebsocketPayloadSize;
      snapshotFile = if gate.snapshotFile == null then "" else gate.snapshotFile;
      inherit (gate) pollInterval allow deny dryRun;
      # Named in refusals: relay-web's lookup.
      lookupUrl = if cfg.web.wot.url == null then "" else cfg.web.wot.url;
      bulk =
        if gate.bulk.enable then
          {
            inherit (gate.bulk) burstBytes perMinuteBytes refuseAnonymousAll dryRun;
          }
        else
          null;
      metered =
        if gate.metered.enable then
          {
            inherit (gate.metered)
              kinds
              bytesPerSat
              mint
              dryRun
              ;
            stateDir = "/var/lib/read-gate";
            # Named in refusals: relay-web's page on how to pay.
            infoUrl = if cfg.web.metering.url == null then "" else cfg.web.metering.url;
          }
        else
          null;
      shed = if gate.shed.enable then { inherit (gate.shed) queueBytes; } else null;
      connections = if gate.connections.max == null then null else { inherit (gate.connections) max reserve; };
      tor =
        if gate.tor.enable then
          {
            listen = "127.0.0.1:${toString gate.tor.port}";
            hosts = gate.tor.onionHosts;
            inherit (gate.tor) requireTier dryRun;
          }
        else
          null;
      tiers = map (t: {
        inherit (t) name firehose bulk;
        match = if t.match == null then null else lib.filterAttrs (_: v: v != null) t.match;
      }) gate.tiers;
    }
  );

  # Checked at build time, without the snapshot: a bad config fails the build
  # instead of the relay. The gate starts without a snapshot (everyone but
  # `allow` is a stranger) and loads it whenever it appears, so a new host can
  # be deployed before its first snapshot push.
  checkedConfig = pkgs.runCommand "read-gate-checked.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
    jq '.snapshotFile = ""' ${gateConfig} > check.json
    ${lib.getExe' gate.package "read-gate"} -check -config check.json
    cp ${gateConfig} $out
  '';

  tierType = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.str;
        description = "Tier name, used by `allow` and in logs and metrics.";
      };
      match = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.submodule {
            options = {
              hop = lib.mkOption {
                type = lib.types.nullOr lib.types.int;
                default = null;
                description = "Snapshot `hop` (0 is the snapshot's root). null matches any.";
              };
              status = lib.mkOption {
                type = lib.types.nullOr (lib.types.enum [ "active" "inactive" ]);
                default = null;
                description = "Snapshot `status`. null matches any; `leaked` never matches.";
              };
              topByPpr = lib.mkOption {
                type = lib.types.nullOr lib.types.ints.unsigned;
                default = null;
                description = "Only the best N matching keys by `ppr` that no earlier tier took.";
              };
            };
          }
        );
        default = null;
        description = "Which snapshot rows belong to the tier. null: members only through `allow`.";
      };
      firehose = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "AUTHed keys of this tier may keep live subscriptions to every kind.";
      };
      bulk = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "AUTHed keys of this tier are exempt from the bulk budget.";
      };
    };
  };
in
{
  # `live` was the first name of `metered`.
  imports = [
    (lib.mkRenamedOptionModule
      [ "services" "nixRelay" "readGate" "live" ]
      [ "services" "nixRelay" "readGate" "metered" ]
    )
  ];

  options.services.nixRelay.readGate = {
    enable = lib.mkEnableOption ''
      read-gate in front of strfry: AUTH on connect, and firehoses only for
      AUTHed keys of the tiers that allow them (docs/read-gate.md). Needs the
      Caddy site block (`caddy.enable`)'';

    package = lib.mkOption {
      type = lib.types.package;
      description = "The relay-policy package (read-gate).";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 8081;
      description = "Localhost port Caddy proxies the relay to.";
    };

    metricsPort = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = 9472;
      description = "Localhost port for Prometheus `/metrics`; null turns it off.";
    };

    dryRun = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Count and log the firehoses read-gate would end, and end none. AUTH
        challenges are sent either way.
      '';
    };

    bulk = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Hold unscoped reads of stored events (REQs without ids, authors or a
          scoping tag, until their EOSE) to a byte budget per IPv4 address or
          IPv6 /64, shared by anonymous and stranger connections. That is what
          crawlers paging through the relay cost. Over it, the subscription
          ends with `CLOSED rate-limited` and new unscoped REQs are refused
          until a quarter of the burst has refilled. Tiers with `bulk = true`
          are exempt; other tiered keys get their own budget.
        '';
      };
      burstBytes = lib.mkOption {
        type = lib.types.ints.positive;
        default = 16 * 1024 * 1024;
        description = ''
          Bytes an address may take at once (event frames before compression).
          The default fits one full page of the heaviest kind: strfry returns at
          most 500 events per filter, and 500 follow lists (kind 3) are ~8 MB.
        '';
      };
      perMinuteBytes = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1024 * 1024;
        description = "Refill per minute, the sustained rate.";
      };
      refuseAnonymousAll = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Answer unauthenticated REQs for every kind (no ids, authors, kinds or
          tags, and no until in the past) with `CLOSED auth-required` pointing
          at NIP-77 negentropy, instead of metering them. Ordinary clients
          don't send these; pollers and dumpers do. AUTHed strangers stay on
          the budget.
        '';
      };
      dryRun = lib.mkOption {
        type = lib.types.bool;
        default = gate.dryRun;
        defaultText = lib.literalExpression "config.services.nixRelay.readGate.dryRun";
        description = "Count and log what the budget would refuse, and refuse nothing.";
      };
    };

    connections = {
      max = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        example = 6000;
        description = ''
          The most client connections that may be open at once, Tor's
          included. Each costs the host about 0.4 MB across Caddy, read-gate
          and strfry. Over it a websocket handshake gets a 503. Connections
          that are already open are never closed for it. null: no cap.
        '';
      };
      reserve = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = if gate.connections.max == null then 0 else gate.connections.max / 6;
        defaultText = lib.literalExpression "connections.max / 6";
        description = ''
          How many of `max` are kept for keys in a tier. Once everyone else
          has the rest, a new connection gets 10 seconds to AUTH as such a
          key, can publish but not read until it does, and is closed
          otherwise (docs/read-gate.md, "Connection cap"). At most half of
          these go to newcomers who haven't AUTHed yet, so it should be well
          above the number of tiered connections you expect.
        '';
      };
    };

    shed = {
      enable = lib.mkEnableOption ''
        dropping live ephemeral events (kinds 20000-29999) for a client that is
        behind on them, so that strfry doesn't hold them in memory. Without it
        a burst that a relay can't deliver as fast as it comes in ends in
        strfry's OOM kill. Stored events and other kinds are never dropped.
        Counted in `read_gate_shed_events_total`; each connection's first is
        logged (`msg=shed`)'';
      queueBytes = lib.mkOption {
        type = lib.types.ints.between 1 (64 * 1024 * 1024);
        default = 64 * 1024;
        description = ''
          Bytes of live ephemeral events that may wait for one client before
          more are dropped. Higher rides out longer stalls, at up to this much
          memory per connection.
        '';
      };
    };

    memoryMax = lib.mkOption {
      type = lib.types.str;
      default = "25%";
      example = "2G";
      description = ''
        read-gate's `MemoryMax`, a share of the host's memory or a size. It is
        a backstop: over it the kernel kills read-gate, which starts again,
        instead of strfry. It used about 700 MB with 13,500 clients.
      '';
    };

    metered = {
      enable = lib.mkEnableOption ''
        charging for the delivery of `kinds`: only keys in a tier and
        connections that prepaid with a Cashu token get their events.
        Publishing them stays free. A connection is told how to pay once;
        later refusals are a bare `CLOSED` (docs/ecash.md). Counted in
        `read_gate_metered_*`. Only a dry run until `metered.dryRun` is
        off'';
      kinds = lib.mkOption {
        type = lib.types.nonEmptyListOf lib.types.ints.unsigned;
        default = [
          25050 # WebRTC signaling
          21421 # OpenTune Connect
          29333 # AndroPack heartbeats
        ];
        description = "Kinds whose readers pay. All draw on the same credit.";
      };
      bytesPerSat = lib.mkOption {
        type = lib.types.ints.between 1 (4 * 1024 * 1024 * 1024);
        default = 64 * 1024 * 1024;
        description = ''
          What one sat buys, in bytes of event frames before compression.
          Credit bought before a change keeps the bytes it was sold with.
        '';
      };
      mint = lib.mkOption {
        type = lib.types.str;
        default = "https://mint.minibits.cash/Bitcoin";
        description = ''
          The Cashu mint whose tokens are taken, the only one read-gate ever
          contacts. It holds the money until you spend it: collected tokens
          are in `/var/lib/read-gate/tokens.txt`, one per line, for you to
          move into a wallet.
        '';
      };
      dryRun = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Count what would be withheld, withhold nothing and take no payment.
          Balances are kept meanwhile.
        '';
      };
    };

    tor = {
      enable = lib.mkEnableOption ''
        a second listener for the relay's onion service. Tor clients all come
        from the local tor daemon, so they can't be told apart by address: on
        this listener every read (REQ, NEG-OPEN) needs AUTH, Tor clients share
        one bulk budget, and no real-IP header is trusted or passed on. Map
        the onion service (`services.tor.relay.onionServices`) to `tor.port`
        on 127.0.0.1'';
      port = lib.mkOption {
        type = lib.types.port;
        default = 8082;
        description = "Localhost port the onion service maps to.";
      };
      onionHosts = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz234567.onion" ];
        description = ''
          The onion service's hostnames. Tor clients name the onion in their
          AUTH's relay tag, so without it every AUTH there is refused.
        '';
      };
      requireTier = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Only keys in a tier may read over Tor, which makes the onion an
          entrance for the web of trust. Off: any valid AUTH will do, so it
          works without a snapshot.
        '';
      };
      dryRun = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Count and log the reads over Tor it would refuse, and refuse none.
          On by default, whatever `dryRun` is: turning it off cuts every Tor
          reader that doesn't AUTH. Watch `read_gate_tor_sessions_total` first.
        '';
      };
    };

    snapshotFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/frenometer/wot.tsv";
      description = ''
        Web-of-trust snapshot (docs/wot.md "Snapshot input"), reloaded when it
        changes. Must be readable by any user. It needn't exist yet: until it
        loads, only `allow` puts keys in tiers (watch
        `read_gate_snapshot_loaded`). null: only `allow`, always.
      '';
    };

    pollInterval = lib.mkOption {
      type = lib.types.str;
      default = "30s";
      description = "How often (Go duration) to check the snapshot file for changes.";
    };

    allow = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Static pubkey (hex) → tier name. Beats the snapshot, not `deny` or a leaked key.";
    };

    deny = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Pubkeys (hex) that are never put in a tier.";
    };

    tiers = lib.mkOption {
      type = lib.types.nonEmptyListOf tierType;
      description = "Tiers, first match wins. Default: the operator's follows to two hops, all with firehoses and exempt from the bulk budget.";
      default = [
        {
          name = "members";
          match.hop = 0;
          firehose = true;
          bulk = true;
        }
        {
          name = "members-hop1";
          match.hop = 1;
          firehose = true;
          bulk = true;
        }
        {
          name = "trusted";
          match = {
            hop = 2;
            status = "active";
          };
          firehose = true;
          bulk = true;
        }
      ];
    };
  };

  config = lib.mkIf (cfg.enable && gate.enable) {
    # The relay's own keys in the first tier, as in the write policy.
    services.nixRelay.readGate.allow = lib.genAttrs cfg.operators (_: lib.mkDefault (builtins.head gate.tiers).name);

    assertions = [
      {
        assertion = cfg.caddy.enable;
        message = "services.nixRelay.readGate needs caddy.enable: Caddy is what sends clients to it.";
      }
      {
        assertion = gate.connections.max != null -> gate.connections.reserve < gate.connections.max;
        message = "services.nixRelay.readGate.connections: reserve must be below max.";
      }
      {
        assertion = gate.tor.enable -> gate.tor.onionHosts != [ ];
        message = "services.nixRelay.readGate.tor needs onionHosts: Tor clients' AUTH names the onion.";
      }
      {
        assertion = gate.tor.enable -> gate.tor.port != gate.port;
        message = "services.nixRelay.readGate.tor.port must differ from readGate.port.";
      }
    ];

    systemd.services.read-gate = {
      description = "Read-side websocket gate in front of strfry";
      wantedBy = [ "multi-user.target" ];
      after = [ "strfry.service" ];
      wants = [ "strfry.service" ];
      serviceConfig = {
        ExecStart = "${lib.getExe' gate.package "read-gate"} -config ${checkedConfig}";
        Restart = "always";
        RestartSec = 2;
        DynamicUser = true;
        # Metering's balances and the tokens received: money, so back it up.
        StateDirectory = "read-gate";
        StateDirectoryMode = "0700";
        # Two descriptors per client: its own and strfry's.
        LimitNOFILE = 2 * cfg.nofiles + 1024;
        MemoryMax = gate.memoryMax;

        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };
  };
}
