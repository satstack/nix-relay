# retention: a daily pass that deletes what the host can't afford to keep
# (docs/retention.md). Replaces `prune`.
#
# `retention.settings` is retention's JSON config. Its classes, budget and
# ratio default to the example profile named by `profile`
# (packages/relay-policy/cmd/retention/examples), set leaf by leaf with
# mkDefault; `classes` is a list, so setting it replaces it whole. Tier
# membership (tiers, allow, deny, snapshotFile) defaults to the write
# policy's, so both agree on who is a member.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixRelay;
  rt = cfg.retention;
  wp = cfg.writePolicy;
  settingsFormat = pkgs.formats.json { };

  examples = ../packages/relay-policy/cmd/retention/examples;
  profileDefaults = lib.importJSON (examples + "/${rt.profile}.json");

  # The same file nixpkgs' services.strfry renders, for `strfry scan` and
  # `strfry delete`.
  strfryConfigFile = settingsFormat.generate "config.json" config.services.strfry.settings;
  strfryBin = "${config.services.strfry.package}/bin/strfry";
  strfryDb = config.services.strfry.settings.db;

  retentionConfig = settingsFormat.generate "retention.json" rt.settings;

  # Same paths as compact-strfry-database's (strfry-relay.nix).
  compactRequest = "${strfryDb}/compact-request";
  compactRecord = "${strfryDb}/compact-record";
  # Whether this pass may compact: deleting, and compaction on.
  compacts = rt.compact.enable && !rt.dryRun;
  # The unit's privileged second step: retention can't stop strfry from its
  # sandbox, so it leaves a request and this starts the compact unit, which
  # takes the maintenance lock retention has just released.
  startCompact = pkgs.writeShellScript "strfry-retention-compact" ''
    if [ -e ${compactRequest} ]; then
      exec ${pkgs.systemd}/bin/systemctl start compact-strfry-database.service
    fi
  '';

  # A bad config fails the build rather than the 04:30 run. The snapshot
  # isn't there at build time, so only the config is checked.
  checkedConfig = pkgs.runCommand "retention-checked.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
    jq '.snapshotFile = ""' ${retentionConfig} > check.json
    ${lib.getExe' rt.package "retention"} -check -config check.json
    cp ${retentionConfig} $out
  '';
in
{
  options.services.nixRelay.retention = {
    enable = lib.mkEnableOption ''
      retention, a daily timer that deletes events by owner class, age and a
      size budget while strfry runs (docs/retention.md). Replaces `prune`'';

    package = lib.mkOption {
      type = lib.types.package;
      description = "The relay-policy package (retention).";
    };

    profile = lib.mkOption {
      type = lib.types.enum [ "public" ];
      default = "public";
      description = "Which example profile `settings` defaults to.";
    };

    settings = lib.mkOption {
      type = settingsFormat.type;
      default = { };
      description = ''
        retention's JSON config (docs/retention.md). Classes, budget and ratio
        default to the `profile`'s example; tiers, allow, deny and
        snapshotFile to the write policy's settings.
      '';
    };

    dryRun = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Report what would be deleted (in the journal and the metrics), delete nothing.";
    };

    onCalendar = lib.mkOption {
      type = lib.types.str;
      default = "*-*-* 04:30:00";
      description = ''
        systemd OnCalendar expression. The pass and any compact share a lock,
        so a weekly compactTimer left on simply waits its turn.
      '';
    };

    compact = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          After a pass that deleted, compact data.mdb when it has grown well
          past its live data (docs/retention.md, "Compaction"). Turns the
          weekly compactTimer off by default. In a dry run the pass only
          reports what it would decide.
        '';
      };
      minBloat = lib.mkOption {
        type = lib.types.number;
        default = 1.5;
        description = "Compact when data.mdb is at least this many times the size of its live events freshly compacted.";
      };
      minReclaim = lib.mkOption {
        type = lib.types.str;
        default = "1G";
        description = "And only when that frees at least this much (bytes, k/M/G suffixes).";
      };
      minInterval = lib.mkOption {
        type = lib.types.str;
        default = "20h";
        example = "3.56d";
        description = ''
          And only this long after the last compact, however it was started.
          Every compact restarts strfry and drops its clients, so this is a
          floor on how often that happens. The pass runs once a day, so the
          interval rounds up to whole days.
        '';
      };
    };

    metricsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/prometheus-node-exporter/textfile/retention.prom";
      description = "Prometheus text file written after each run, for node_exporter's textfile collector.";
    };
  };

  config = lib.mkIf (cfg.enable && rt.enable) {
    assertions = [
      {
        assertion = rt.dryRun || !cfg.prune.enable;
        message = "services.nixRelay: retention deletes (dryRun = false) and prune is still enabled; disable prune.";
      }
      {
        assertion = wp.enable || rt.settings ? tiers;
        message = "services.nixRelay.retention: without writePolicy, set retention.settings.tiers (and allow, deny, snapshotFile).";
      }
    ];

    services.nixRelay.retention.settings = lib.mkMerge [
      (lib.mapAttrsRecursive (_: lib.mkDefault) profileDefaults)
      (lib.mkIf wp.enable {
        tiers = lib.mkDefault (map (t: { inherit (t) name; } // lib.optionalAttrs (t ? match) { inherit (t) match; }) wp.settings.tiers);
        allow = lib.mkDefault (wp.settings.allow or { });
        deny = lib.mkDefault (wp.settings.deny or [ ]);
        snapshotFile = lib.mkDefault (wp.settings.snapshotFile or "");
      })
      # Without the write policy, the operators go in the first tier here;
      # with it they come in its allow list.
      # (The assertion above requires tiers then.)
      (lib.mkIf (!wp.enable) {
        allow = lib.genAttrs cfg.operators (
          _: lib.mkDefault (builtins.head (rt.settings.tiers or [ { name = ""; } ])).name
        );
      })
      {
        strfry = lib.mkDefault [
          strfryBin
          "--config=${strfryConfigFile}"
        ];
        dbFile = lib.mkDefault "${strfryDb}/data.mdb";
        dryRun = lib.mkDefault rt.dryRun;
        compact = lib.mapAttrs (_: lib.mkDefault) {
          inherit (rt.compact) enable minBloat minReclaim minInterval;
          requestFile = compactRequest;
          recordFile = compactRecord;
        };
        metricsFile = lib.mkIf (rt.metricsFile != null) (lib.mkDefault rt.metricsFile);
      }
    ];

    services.nixRelay.compactTimer.enable = lib.mkIf compacts (lib.mkDefault false);

    systemd.tmpfiles.rules = lib.optional (rt.metricsFile != null) "d ${dirOf rt.metricsFile} 0755 strfry strfry -";

    systemd.services.strfry-retention = {
      description = "Delete what the relay can't afford to keep (retention)";
      after = [ "strfry.service" ];
      serviceConfig = {
        Type = "oneshot";
        # Never during compact-strfry-database: its catch-up replays writes,
        # not deletes, so events deleted mid-compact would come back
        # (docs/retention.md, "Live compaction"). The later of the two waits.
        ExecStart = "${pkgs.util-linux}/bin/flock /run/strfry-maintenance.lock ${lib.getExe' rt.package "retention"} -config ${checkedConfig}";
        # "+": as root, outside the sandbox below. Runs only after a
        # successful pass; a failed compact fails the unit.
        ExecStartPost = lib.mkIf compacts "+${startCompact}";
        # strfry's user: `strfry scan` and `delete` open the LMDB
        # environment, and delete writes to it.
        User = "strfry";
        Group = "strfry";
        Nice = 19;
        IOSchedulingClass = "idle";
        ReadWritePaths = [ strfryDb ] ++ lib.optional (rt.metricsFile != null) (dirOf rt.metricsFile);
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateNetwork = true;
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
        RestrictAddressFamilies = [ "AF_UNIX" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
        UMask = "0022";
      };
    };

    systemd.timers.strfry-retention = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = rt.onCalendar;
        Persistent = true;
      };
    };
  };
}
