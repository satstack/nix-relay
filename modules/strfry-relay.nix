{ config, lib, pkgs, ... }:

let
  cfg = config.services.nixRelay;

  virtualHosts =
    if cfg.virtualHosts != [ ] then cfg.virtualHosts else [ cfg.relayName ];

  settingsFormat = pkgs.formats.json { };
  strfryConfigFile = settingsFormat.generate "config.json" config.services.strfry.settings;

  staticRoot = cfg.staticRoot;

  nip5Minified =
    if cfg.nip5 != null then builtins.toJSON (builtins.fromJSON cfg.nip5) else null;

  nip5CaddyHandlers =
    if nip5Minified != null then
      ''
        # NIP-05
        handle /.well-known/nostr.json {
            header Content-Type "application/json"
            header Access-Control-Allow-Origin "*"
            header Access-Control-Allow-Headers "*"
            header Access-Control-Allow-Methods "GET, OPTIONS"
            respond `${nip5Minified}` 200
        }
      ''
    else
      "";

  strfryDb = config.services.strfry.settings.db;
  strfryBin = "${config.services.strfry.package}/bin/strfry";

  # Lock shared by the jobs that write to or replace data.mdb behind strfry's
  # back (compact here, retention's deletes): one at a time, the later waits.
  maintenanceLock = "/run/strfry-maintenance.lock";

  # The same settings with db in a side directory: the compacted copy that
  # the catch-up imports into.
  compactDir = "${strfryDb}/compact";
  # retention asks for a compact through compactRequest (its live JSON bytes,
  # one number) and reads compactRecord ("unix before after kept down") on
  # its next pass. Same paths in retention.nix.
  compactRequest = "${strfryDb}/compact-request";
  compactRecord = "${strfryDb}/compact-record";
  compactConfigFile = settingsFormat.generate "compact-config.json" (
    config.services.strfry.settings // { db = compactDir; }
  );

  compactStrfryScript = pkgs.writeShellScript "compact-strfry-database.sh" ''
    # LMDB compaction with strfry running (docs/retention.md, "Live
    # compaction"), when retention asks for it or on the weekly timer. `strfry compact` copies a read-transaction snapshot, so
    # strfry keeps serving and writing during the copy. The events it stores
    # meanwhile are those above the copy's most recent levId: they're replayed
    # into the copy (export --after-lev-id | import, the relay's own write
    # path) while live, then once more with strfry stopped, just before the
    # swap. Downtime is that last round plus a restart, about 2 s.
    #
    # Deletes outside the write path during the copy would come back, so
    # this waits for retention (and retention for this) on ${maintenanceLock}.
    # Expired and ephemeral events that come back are strfry's own cleanup's.
    #
    # Leaves ${compactRecord} for retention: when it finished, data.mdb
    # before and after, the live JSON bytes retention's request named (-
    # when started otherwise) and how long strfry was down.
    set -euo pipefail
    exec 9< ${maintenanceLock}
    ${pkgs.util-linux}/bin/flock 9

    kept=-
    if [ -e ${compactRequest} ]; then
      kept=$(${pkgs.coreutils}/bin/head -n1 ${compactRequest})
      ${pkgs.coreutils}/bin/rm -f ${compactRequest}
      case "$kept" in ""|*[!0-9]*) kept=- ;; esac
    fi

    db=${strfryDb}
    new=${compactDir}
    # As strfry (it owns the LMDB files); runuser needs no doas rule.
    live() { ${pkgs.util-linux}/bin/runuser -u strfry -- ${strfryBin} --config=${strfryConfigFile} "$@"; }
    copy() { ${pkgs.util-linux}/bin/runuser -u strfry -- ${strfryBin} --config=${compactConfigFile} "$@"; }
    levId() { copy info 2>/dev/null | ${pkgs.gawk}/bin/awk '/^Most recent levId: / { print $4 }'; }
    stopped=0

    # Failing before the swap leaves data.mdb as it was; bring strfry back
    # if we stopped it.
    cleanup() {
      if [ "$stopped" -eq 1 ]; then
        ${pkgs.systemd}/bin/systemctl start strfry || true
      fi
      ${pkgs.coreutils}/bin/rm -rf "$new"
    }
    trap cleanup EXIT

    ${pkgs.coreutils}/bin/rm -rf "$new"
    ${pkgs.coreutils}/bin/install -d -m 0755 -o strfry -g strfry "$new"

    SECONDS=0
    size_before=$(${pkgs.coreutils}/bin/stat -c %s "$db/data.mdb")
    live compact "$new/data.mdb"
    after=$(levId)
    if [ -z "$after" ]; then
      echo "strfry info prints no levId: services.nixRelay.package lacks strfry-export-after-lev-id.patch" >&2
      exit 1
    fi
    echo "compacted in ''${SECONDS}s, $(${pkgs.coreutils}/bin/stat -c %s "$db/data.mdb") -> $(${pkgs.coreutils}/bin/stat -c %s "$new/data.mdb") bytes, levId $after"

    # One round: the events stored after $after, into the copy.
    catchup() {
      local n
      live export --fried --after-lev-id="$after" 2> "$new/export.err" > "$new/delta.jsonl"
      n=$(${pkgs.coreutils}/bin/wc -l < "$new/delta.jsonl")
      copy import --fried --no-verify < "$new/delta.jsonl" 2> "$new/import.err"
      after=$(${pkgs.gawk}/bin/awk '/^lastLevId / { print $2 }' "$new/export.err")
      [ -n "$after" ] || { ${pkgs.coreutils}/bin/cat "$new/export.err" >&2; return 1; }
      echo "$1: $n events, through levId $after"
      last=$n
    }

    # While live, until a round is small (each covers the previous one's time).
    for round in 1 2 3 4 5; do
      catchup "live round $round"
      if [ "$last" -lt 100 ]; then break; fi
    done

    SECONDS=0
    ${pkgs.systemd}/bin/systemctl stop strfry
    stopped=1
    catchup "final round"
    size_after=$(${pkgs.coreutils}/bin/stat -c %s "$new/data.mdb")
    ${pkgs.coreutils}/bin/mv "$new/data.mdb" "$db/data.mdb"
    ${pkgs.systemd}/bin/systemctl start strfry
    stopped=0
    down=$SECONDS
    echo "strfry was down ''${down}s"
    echo "$(${pkgs.coreutils}/bin/date +%s) $size_before $size_after $kept $down" > ${compactRecord}.tmp
    ${pkgs.coreutils}/bin/mv ${compactRecord}.tmp ${compactRecord}
  '';

  caddySiteBlock = ''
    ${lib.concatStringsSep ", " virtualHosts} {
        handle /favicon.ico {
            root * ${staticRoot}
            file_server
        }

        handle_path /static/* {
            root * ${staticRoot}/static
            file_server
        }

        ${nip5CaddyHandlers}${cfg.caddy.extraHandlers}

        # CORS
        @preflight method OPTIONS
        handle @preflight {
            header Access-Control-Allow-Origin "*"
            header Access-Control-Allow-Headers "*"
            header Access-Control-Allow-Methods "GET, POST, OPTIONS"
            respond "" 204
        }

${relayRoutes}
    }
  '';

  # strfry, or read-gate in front of it (modules/read-gate.nix).
  relayUpstream = "http://127.0.0.1:${toString (if cfg.readGate.enable then cfg.readGate.port else cfg.port)}";
  relayRoutes =
    if cfg.web.enable then
      ''
        # Nostr clients (websockets) and NIP-11 go to the relay, every other
        # request to relay-web (modules/relay-web.nix).
        @nostrWebsocket header_regexp Upgrade (?i)^websocket$
        @nostrInfo header_regexp Accept (?i)application/nostr\+json
        handle @nostrWebsocket {
            reverse_proxy ${relayUpstream}
        }
        handle @nostrInfo {
            reverse_proxy ${relayUpstream}
        }
        # strfry's Prometheus metrics, as before relay-web: an outside
        # Prometheus scrapes https://<relay>/metrics.
        handle /metrics {
            reverse_proxy ${relayUpstream}
        }
        handle {
            encode zstd gzip
            reverse_proxy 127.0.0.1:${toString cfg.web.port}
        }
      ''
    else
      ''
        reverse_proxy ${relayUpstream}
      '';

  faviconTmpfilesRule =
    lib.optional (cfg.faviconFile != null)
      "L+ ${staticRoot}/favicon.ico - - - - ${cfg.faviconFile}";

  nixRelayLib = ../lib;

  spaceReportScript = pkgs.writeText "space-report.ts" (
    builtins.readFile (nixRelayLib + "/space-report.ts")
  );

  strfrySpaceReport = pkgs.writeShellScriptBin "strfry-space-report" ''
    set -euo pipefail
    export DENO_DIR=/var/lib/strfry/cache
    cd /var/lib/strfry
    ${strfryBin} --config=${strfryConfigFile} export \
      | ${cfg.denoPackage}/bin/deno run --allow-read ${spaceReportScript} "$@"
  '';

  pruneBundle =
    if cfg.prune.enable then
      pkgs.runCommand "strfry-prune-bundle" { } ''
        mkdir -p $out
        cp ${nixRelayLib}/prune-main.ts $out/main.ts
        cp ${nixRelayLib}/nip69-order.ts $out/nip69-order.ts
        cp ${cfg.prune.policyFile} $out/policy.ts
      ''
    else
      null;

  pruneDenoImportMapFlag =
    if cfg.prune.denoImportMap != null then "--import-map=${cfg.prune.denoImportMap} " else "";

  pruningStrfryScript =
    if cfg.prune.enable then
      pkgs.writeShellScript "pruning-strfry-database.sh" (
        ''
          # Quarterly retention pass: export JSONL → filter (host policy + NIP-69) →
          # import → compact. Runs as root; strfry CLI runs as strfry via doas.
          set -euo pipefail

          db=${strfryDb}
          stopped=0
          workfile=""

          cleanup() {
            rm -f "$workfile"
            if [ "$stopped" -eq 1 ]; then
              ${pkgs.systemd}/bin/systemctl start strfry || true
            fi
          }
          trap cleanup EXIT

        ''
        + lib.optionalString cfg.prune.stopStrfry ''
          # Quiesce the live DB before export (default; see prune.stopStrfry).
          ${pkgs.systemd}/bin/systemctl stop strfry
          stopped=1

        ''
        + ''
          echo Beginning pruning task.

          ${pkgs.coreutils}/bin/install -d -m 0755 -o strfry -g strfry "$db"
          cd "$db"

          workfile=$(${pkgs.coreutils}/bin/mktemp "$db/.pruning.XXXXXX.jsonl")

          # pipefail: abort if export or Deno filter fails (data.mdb untouched).
          ${pkgs.doas}/bin/doas -u strfry ${strfryBin} --config=${strfryConfigFile} export \
            | ${cfg.denoPackage}/bin/deno run --allow-read --allow-write ${pruneDenoImportMapFlag}${pruneBundle}/main.ts > "$workfile"

          # Snapshot current DB aside; import builds a new data.mdb from workfile.
          ${pkgs.coreutils}/bin/mv -v "$db/data.mdb" "$db/archive.mdb"

          if ! ${pkgs.doas}/bin/doas -u strfry ${strfryBin} --config=${strfryConfigFile} import --no-verify < "$workfile"; then
            # Import failed: put the pre-prune database back.
            ${pkgs.coreutils}/bin/mv -v "$db/archive.mdb" "$db/data.mdb"
            exit 1
          fi

          if ! ${pkgs.doas}/bin/doas -u strfry ${strfryBin} --config=${strfryConfigFile} compact "$db/compact.mdb"; then
            # Import succeeded; keep imported data.mdb, drop partial compact only.
            rm -f "$db/compact.mdb"
            exit 1
          fi

          ${pkgs.coreutils}/bin/mv -v "$db/compact.mdb" "$db/data.mdb"
          rm -f "$db/archive.mdb"
          rm -f "$workfile"
          workfile=""

        ''
        + lib.optionalString cfg.prune.stopStrfry ''
          ${pkgs.systemd}/bin/systemctl start strfry
          stopped=0

        ''
        + ''
          trap - EXIT
          echo Pruning task completed.
        ''
      )
    else
      null;
in
{
  imports = [
    (lib.mkRemovedOptionModule [ "services" "nixRelay" "yesstrThreads" ]
      "strfry removed yesstr in 2023 (0.9.x); the setting had no effect.")
  ];

  options.services.nixRelay = {
    enable = lib.mkEnableOption "strfry relay orchestration via nix-relay";

    relayName = lib.mkOption {
      type = lib.types.str;
      default = "example.com";
      description = "Primary relay name; used for static paths and strfry relay info when not overridden.";
    };

    virtualHosts = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Hostnames served by Caddy for this relay. Defaults to [ relayName ] when empty.
      '';
    };

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.strfry;
      description = "strfry package.";
    };

    denoPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.deno;
      description = "Deno package used for write-policy plugins and added to the strfry service PATH.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 8080;
      description = "strfry relay listen port (behind Caddy).";
    };

    nofiles = lib.mkOption {
      type = lib.types.int;
      default = 65536;
      description = "strfry relay.nofiles setting.";
    };

    realIpHeader = lib.mkOption {
      type = lib.types.str;
      default = "x-forwarded-for";
      description = "strfry relay.realIpHeader setting.";
    };

    staticRoot = lib.mkOption {
      type = lib.types.str;
      default = "/var/www/${cfg.relayName}";
      description = "Document root for favicon and static assets.";
    };

    faviconFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional favicon source file symlinked into staticRoot.";
    };

    relayInfo = lib.mkOption {
      type = lib.types.submodule {
        options = {
          name = lib.mkOption {
            type = lib.types.str;
            default = cfg.relayName;
          };
          description = lib.mkOption {
            type = lib.types.str;
            default = "public nostr relay running strfry";
          };
          pubkey = lib.mkOption {
            type = lib.types.str;
            description = "Relay operator pubkey (hex, no 0x prefix).";
          };
          contact = lib.mkOption {
            type = lib.types.str;
            description = "Relay operator contact (email or nostr npub).";
          };
          icon = lib.mkOption {
            type = lib.types.str;
            default = "https://${cfg.relayName}/favicon.ico";
          };
        };
      };
      default = { };
      description = "strfry relay.info fields; pubkey and contact must be set per relay.";
    };

    operators = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[0-9a-f]{64}");
      default = [ cfg.relayInfo.pubkey ];
      defaultText = lib.literalExpression "[ config.services.nixRelay.relayInfo.pubkey ]";
      description = ''
        The relay's own keys (hex): operator and admins. Each is put in the
        first tier of the write policy, read-gate and retention through their
        `allow` lists (mkDefault per key, so a host's own entry wins), so the
        relay always accepts and keeps their events, profiles included.
        relay-web shows them as the relay's admins.
      '';
    };

    writePolicyScript = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Path to the write-policy plugin executable (e.g. a Deno runner script).
        When null, no writePolicy block is set by this module.
      '';
    };

    nip5 = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = ''
        {
          "names": {
            "_": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          },
          "relays": {
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": [
              "wss://example.com"
            ]
          }
        }
      '';
      description = ''
        Block quoted NIP-05 nostr.json document. When set, the module validates
        and minifies it at eval time and serves `/.well-known/nostr.json` via Caddy.
        No default identity is provided; set this per relay on the host.
      '';
    };

    caddy = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Whether to append a Caddy site block for this relay.";
          };
          extraHandlers = lib.mkOption {
            type = lib.types.lines;
            default = "";
            description = ''
              Additional Caddy handlers inserted after static assets and NIP-05
              (when `nip5` is set) and before CORS.
            '';
          };
        };
      };
      default = { };
    };

    compactTimer = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Whether to enable the weekly strfry database compact timer.
              Off by default where retention deletes and compacts
              (retention.compact).
            '';
          };
          onCalendar = lib.mkOption {
            type = lib.types.str;
            # After retention's daily 04:30 pass, so the compact reclaims
            # what it freed (a run that overlaps waits on the lock anyway).
            default = "Sun *-*-* 05:00:00";
            description = "systemd OnCalendar expression for compact-strfry-database.";
          };
          persistent = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "systemd timer Persistent flag.";
          };
        };
      };
      default = { };
    };

    shellAliases = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install bash shell aliases for strfry CLI and strfry-space-report (when
        spaceReport.enable). Fish aliases are added only when programs.fish.enable
        is true.
      '';
    };

    spaceReport = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Install strfry-space-report (export JSONL → Deno summary) and
              optional shell aliases when shellAliases is true.
            '';
          };
        };
      };
      default = { };
    };

    networkTuning = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = ''
              Apply sysctl tuning for high-connection relay workloads behind a
              reverse proxy (ephemeral local port range and TCP FIN timeout).
            '';
          };

          ipLocalPortRange = lib.mkOption {
            type = lib.types.str;
            default = "10000 65535";
            description = ''
              Value for net.ipv4.ip_local_port_range. Widen the ephemeral port
              range to reduce EADDRNOTAVAIL under bursty localhost proxy load.
            '';
          };

          tcpFinTimeout = lib.mkOption {
            type = lib.types.str;
            default = "15";
            description = ''
              Value for net.ipv4.tcp_fin_timeout. Shorten FIN-WAIT/TIME_WAIT
              pressure during websocket churn.
            '';
          };
        };
      };
      default = { };
    };

    memoryLow = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = "40%";
      example = "3G";
      description = ''
        `MemoryLow=` for strfry.service and system.slice: under memory
        pressure the kernel reclaims other units' page cache (the journal,
        backups) before strfry's, up to this much. strfry reads data.mdb
        through mmap, so its pages leaving the cache means major faults on
        every query (docs/retention.md, "Why pruning lowers CPU and memory").
        Best effort, not a reservation. A percentage is of physical memory.
        system.slice gets the same value because with the
        `memory_recursiveprot` cgroup mount option (systemd's default) a
        child's protection is capped by its parent's. Pages a prune or
        compact writes are charged to that job, so the new file is protected
        once strfry has faulted it back in. null leaves both unset.
      '';
    };

    prune = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Whether to enable quarterly strfry database pruning.";
          };

          policyFile = lib.mkOption {
            type = lib.types.nullOr lib.types.path;
            default = null;
            description = ''
              Host-owned Deno module exporting `shouldKeepEvent(event, line)`.
              Bundled with nix-relay prune runner and shared NIP-69 handling at eval time.
            '';
          };

          onCalendar = lib.mkOption {
            type = lib.types.str;
            default = "Sun *-01,04,07,10-01..07 01:00:00";
            description = "systemd OnCalendar expression for prune-strfry-database.";
          };

          persistent = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "systemd timer Persistent flag.";
          };

          stopStrfry = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = ''
              Stop strfry before prune and start it afterward (handled inside the
              prune script with EXIT trap). When false, pruning runs against a live
              database; unsafe for production.
            '';
          };

          denoImportMap = lib.mkOption {
            type = lib.types.nullOr lib.types.path;
            default = null;
            description = ''
              Optional Deno import map for the prune policy (e.g. sqlite version pin).
            '';
          };
        };
      };
      default = { };
    };

    prometheus = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = ''
              Enable a local Prometheus service and scrape strfry's built-in
              `/metrics` endpoint on the relay listen port.
            '';
          };

          jobName = lib.mkOption {
            type = lib.types.str;
            default = "strfry";
            description = "Prometheus scrape job name.";
          };

          scrapeInterval = lib.mkOption {
            type = lib.types.str;
            default = "30s";
            description = "Prometheus scrape_interval for the strfry job.";
          };

          target = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1:${toString cfg.port}";
            description = ''
              Host:port Prometheus scrapes. Defaults to loopback and
              services.nixRelay.port (strfry relay listen port).
            '';
          };

          metricsPath = lib.mkOption {
            type = lib.types.str;
            default = "/metrics";
            description = "HTTP path for strfry Prometheus metrics.";
          };
        };
      };
      default = { };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.prune.enable || cfg.prune.policyFile != null;
        message = "services.nixRelay.prune.policyFile must be set when prune.enable is true";
      }
    ];
    services.strfry = {
      enable = lib.mkDefault true;
      package = lib.mkDefault cfg.package;
      # mkDefault on each leaf, not on the whole block, so a host can override
      # one setting with a plain definition and keep the rest.
      settings = lib.mkMerge [
        (lib.mapAttrsRecursive (_: lib.mkDefault) {
          relay = {
            port = cfg.port;
            nofiles = cfg.nofiles;
            realIpHeader = cfg.realIpHeader;

            info = {
              name = cfg.relayInfo.name;
              description = cfg.relayInfo.description;
              pubkey = cfg.relayInfo.pubkey;
              contact = cfg.relayInfo.contact;
              icon = cfg.relayInfo.icon;
            };
          };

          # With read-ahead on, every page fault in the LMDB mmap also pulls
          # neighbouring pages into the page cache. Once the DB outgrows RAM
          # that evicts pages other queries need, and reads stall while
          # writes still succeed. noReadAhead sets
          # MDB_NORDAHEAD (madvise MADV_RANDOM). While the DB fits in RAM it
          # only slows cold-cache warm-up after a restart. Needs a restart.
          dbParams.noReadAhead = true;
        })
        {
          relay.writePolicy = lib.mkIf (cfg.writePolicyScript != null) {
            plugin = lib.mkDefault "${cfg.writePolicyScript}";
          };
        }
      ];
    };

    services.caddy.extraConfig = lib.mkIf cfg.caddy.enable (
      lib.mkAfter caddySiteBlock
    );

    services.prometheus = lib.mkIf cfg.prometheus.enable {
      enable = lib.mkDefault true;
      scrapeConfigs = lib.mkAfter [
        {
          job_name = cfg.prometheus.jobName;
          scheme = "http";
          scrape_interval = cfg.prometheus.scrapeInterval;
          metrics_path = cfg.prometheus.metricsPath;
          static_configs = [
            {
              targets = [ cfg.prometheus.target ];
              labels = { relay = cfg.relayName; };
            }
          ];
        }
      ];
    };

    boot.kernel.sysctl = lib.mkIf cfg.networkTuning.enable {
      "net.ipv4.ip_local_port_range" = cfg.networkTuning.ipLocalPortRange;
      "net.ipv4.tcp_fin_timeout" = cfg.networkTuning.tcpFinTimeout;
    };

    systemd.tmpfiles.rules = lib.mkAfter (
      [
        "d ${staticRoot} 0755 root root -"
        "d /var/lib/strfry/cache 0755 strfry strfry -"
        # compact-strfry-database and strfry-retention take turns on it.
        "f ${maintenanceLock} 0644 strfry strfry -"
      ]
      ++ faviconTmpfilesRule
    );

    systemd.services.strfry = lib.mkMerge [
      (lib.mkIf (cfg.writePolicyScript != null) {
        # nixpkgs services.strfry sets MemoryDenyWriteExecute and @system-service
        # without mkDefault; mkDefault here would lose to those values. Deno/V8
        # needs JIT (MDWE off) and pkey_alloc (@pkey is not in @system-service).
        serviceConfig = {
          MemoryDenyWriteExecute = lib.mkForce false;
          SystemCallFilter = lib.mkForce [ ];
          Environment = [ "DENO_DIR=/var/lib/strfry/cache" ];
        };
        path = lib.mkAfter [ pkgs.bash cfg.denoPackage ];
      })
      (lib.mkIf (cfg.memoryLow != null) {
        serviceConfig.MemoryLow = cfg.memoryLow;
      })
    ];

    systemd.slices.system.sliceConfig.MemoryLow = lib.mkIf (cfg.memoryLow != null) (
      lib.mkDefault cfg.memoryLow
    );

    systemd.services.caddy = {
      unitConfig.StartLimitIntervalSec = lib.mkForce "0";
      serviceConfig.Restart = "on-failure";
    };

    # Always there, for retention's requests and by hand; the timer is optional.
    systemd.services.compact-strfry-database = {
      description = "Compact and defragment strfry database";
      serviceConfig = {
        Type = "oneshot";
        WorkingDirectory = "/var/lib/strfry";
        ExecStart = "${compactStrfryScript}";
      };
    };

    systemd.timers.compact-strfry-database = lib.mkIf cfg.compactTimer.enable {
      description = "Compact and defragment strfry database";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.compactTimer.onCalendar;
        Persistent = cfg.compactTimer.persistent;
      };
    };

    systemd.services.prune-strfry-database = lib.mkIf cfg.prune.enable {
      description = "Prune strfry database";
      serviceConfig = {
        Type = "oneshot";
        WorkingDirectory = "/var/lib/strfry";
        ExecStart = "${pruningStrfryScript}";
        Environment = [ "DENO_DIR=/var/lib/strfry/cache" ];
      };
      path = lib.mkAfter [ pkgs.bash cfg.denoPackage pkgs.doas ];
    };

    systemd.timers.prune-strfry-database = lib.mkIf cfg.prune.enable {
      description = "Prune strfry database";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.prune.onCalendar;
        Persistent = cfg.prune.persistent;
      };
    };

    environment.systemPackages = lib.mkIf cfg.spaceReport.enable [ strfrySpaceReport ];

    programs.bash.shellAliases = lib.mkIf cfg.shellAliases (
      {
        strfry = "doas -u strfry ${strfryBin} --config=${strfryConfigFile}";
      }
      // lib.optionalAttrs cfg.spaceReport.enable {
        strfry-space-report = "doas -u strfry strfry-space-report";
      }
    );

    programs.fish.shellAliases = lib.mkIf (cfg.shellAliases && config.programs.fish.enable) (
      {
        strfry = "doas -u strfry ${strfryBin} --config=${strfryConfigFile}";
      }
      // lib.optionalAttrs cfg.spaceReport.enable {
        strfry-space-report = "doas -u strfry strfry-space-report";
      }
    );
  };
}
