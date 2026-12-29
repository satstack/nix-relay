# strfry-policy as strfry's write-policy plugin, and relay-signals beside it
# (docs/write-policy.md).
#
# `writePolicy.settings` is the plugin's JSON config. Its defaults are the
# example profile named by `profile` (packages/relay-policy/cmd/strfry-policy/
# examples), set leaf by leaf with mkDefault, so a host overrides single
# values (`settings.snapshotFile`, `settings.strangers.maxSize`) and keeps the
# rest. Lists such as `tiers` are leaves: setting one replaces it whole.
#
# With `links.enable`, strangers' replies to members that carry a link need a
# relay list or a zap sent. relay-signals keeps the file of such keys, from
# the relay's database and from indexers for keys the plugin refused.
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.services.nixRelay;
  wp = cfg.writePolicy;
  links = wp.links;
  settingsFormat = pkgs.formats.json { };

  examples = ../packages/relay-policy/cmd/strfry-policy/examples;
  profileDefaults = lib.importJSON (examples + "/${wp.profile}.json");

  signalsFile = "/var/lib/relay-signals/signals.txt";
  queueSocket = "/run/relay-signals/queue.sock";

  policyConfig = settingsFormat.generate "strfry-policy.json" (
    wp.settings
    # Refusals that depend on whose key it is name relay-web's lookup. Not in
    # `settings`: whether the page is on depends on them.
    // lib.optionalAttrs (cfg.web.wot.url != null) { lookupUrl = cfg.web.wot.url; }
  );

  # The plugin refuses to start on a bad config, and strfry then refuses
  # every write: check it at build time. The snapshot isn't there yet, so
  # only the config is checked.
  checkedConfig = pkgs.runCommand "strfry-policy-checked.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
    jq '.snapshotFile = ""' ${policyConfig} > check.json
    ${lib.getExe' wp.package "strfry-policy"} -check -config check.json
    cp ${policyConfig} $out
  '';

  # strfry checks events.maxEventSize before the plugin runs, so it must be
  # the largest maxSize the plugin allows anyone, or the tiers' limits are
  # unreachable. Sizes as the plugin parses them (tiers.ParseBytes): a number
  # of bytes or a string like "64k", decimal units.
  parseBytes =
    v:
    if builtins.isInt v then
      v
    else
      let
        m = builtins.match "([0-9.]+)([KMGT]?)B?" (lib.toUpper (lib.replaceStrings [ " " ] [ "" ] v));
        units = {
          "" = 1;
          K = 1000;
          M = 1000000;
          G = 1000000000;
          T = 1000000000000;
        };
      in
      if m == null then
        throw "services.nixRelay.writePolicy: size ${builtins.toJSON v} isn't a number or a string like \"64k\""
      else
        builtins.floor (builtins.fromJSON (builtins.elemAt m 0) * units.${builtins.elemAt m 1});
  s = wp.settings;
  ephemeralHosted = (s.ephemeral.kinds or [ ]) != [ ];
  # Under a dry run the plugin refuses nothing, so strfry's own limits stay.
  policyMaxEventSize = lib.foldl' lib.max 0 (
    map (t: parseBytes t.maxSize) s.tiers
    ++ [ (parseBytes s.strangers.maxSize) ]
    ++ lib.optional ephemeralHosted (parseBytes s.ephemeral.maxSize)
  );
  enforcing = !(s.dryRun or false);

  pluginScript = pkgs.writeShellScript "strfry-policy" ''
    exec ${lib.getExe' wp.package "strfry-policy"} -config ${checkedConfig}
  '';

  # The same file nixpkgs' services.strfry renders, for `strfry scan`.
  strfryConfigFile = settingsFormat.generate "config.json" config.services.strfry.settings;
  strfryBin = "${config.services.strfry.package}/bin/strfry";
  strfryDb = config.services.strfry.settings.db;

  hardening = {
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
in
{
  options.services.nixRelay.writePolicy = {
    enable = lib.mkEnableOption ''
      strfry-policy, the web-of-trust write policy, as strfry's write-policy
      plugin. Replaces `writePolicyScript`'';

    package = lib.mkOption {
      type = lib.types.package;
      description = "The relay-policy package (strfry-policy, relay-signals).";
    };

    profile = lib.mkOption {
      type = lib.types.enum [
        "public"
        "community"
      ];
      default = "public";
      description = ''
        Which example profile `settings` defaults to: `public` (strangers
        publish any kind within a budget) or `community` (strangers may only
        write to the community, `requireAddressed`).
      '';
    };

    settings = lib.mkOption {
      type = settingsFormat.type;
      default = { };
      description = ''
        strfry-policy's JSON config (docs/write-policy.md). Defaults to the
        `profile`'s example, leaf by leaf.
      '';
    };

    dryRun = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Accept everything and count and log what would have been refused.";
    };

    metricsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/prometheus-node-exporter/textfile/strfry-policy.prom";
      description = ''
        Prometheus text file the plugin rewrites every 30 s, for
        node_exporter's textfile collector (strfry starts the plugin, so it
        can't hold a port). Its directory is made writable for strfry.
      '';
    };

    links = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Due diligence for strangers' links: a stranger's event of `kinds`,
          addressed to an inbox tier, carrying an http(s) link that isn't
          media, is refused unless the author has a relay list (10002) or has
          sent a zap. Refused authors are looked up by relay-signals, so a
          retry a minute later passes.
        '';
      };
      kinds = lib.mkOption {
        type = lib.types.listOf lib.types.int;
        default = [
          1
          1111
          1244
        ];
        description = "Kinds the rule applies to: notes (replies, mentions, quotes), comments, voice replies.";
      };
      indexers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "wss://purplepag.es"
          "wss://relay.damus.io"
          "wss://nos.lol"
        ];
        description = "Relays relay-signals asks for refused authors' relay lists (kind 10002).";
      };
      zapRelays = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "wss://relay.damus.io"
          "wss://nos.lol"
          "wss://relay.primal.net"
        ];
        description = "Relays relay-signals asks for zap receipts naming refused authors as sender.";
      };
      scanEvery = lib.mkOption {
        type = lib.types.str;
        default = "24h";
        description = "How often (Go duration) relay-signals rescans the relay's database for relay lists and zap receipts.";
      };
      metricsFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/var/lib/prometheus-node-exporter/textfile/relay-signals.prom";
        description = "Prometheus text file relay-signals rewrites every 30 s.";
      };
    };
  };

  config = lib.mkIf (cfg.enable && wp.enable) {
    assertions = [
      {
        assertion = cfg.writePolicyScript == null;
        message = "services.nixRelay: set writePolicyScript or writePolicy.enable, not both.";
      }
      {
        assertion = !enforcing || config.services.strfry.settings.events.maxEventSize >= policyMaxEventSize;
        message = ''
          services.nixRelay.writePolicy: strfry's events.maxEventSize
          (${toString config.services.strfry.settings.events.maxEventSize}) is below the largest maxSize in
          writePolicy.settings (${toString policyMaxEventSize}), so strfry refuses events the policy
          allows. Lower the policy's maxSize instead.
        '';
      }
    ];

    # strfry's size limits follow the policy's (docs/write-policy.md, "Size
    # limits"): the largest maxSize, and twice that for a websocket message,
    # strfry's own ratio, never below its default of 128 KiB. The plugin
    # holds each class to its own maxSize; ephemeral kinds to
    # ephemeral.maxSize, which ephemeral.dryRun doesn't relax.
    services.strfry.settings.events.maxEventSize = lib.mkIf enforcing (lib.mkDefault policyMaxEventSize);
    services.strfry.settings.relay.maxWebsocketPayloadSize = lib.mkIf enforcing (
      lib.mkDefault (lib.max 131072 (2 * policyMaxEventSize))
    );

    services.nixRelay.writePolicy.settings = lib.mkMerge [
      (lib.mapAttrsRecursive (_: lib.mkDefault) profileDefaults)
      {
        dryRun = lib.mkDefault wp.dryRun;
        metricsFile = lib.mkIf (wp.metricsFile != null) (lib.mkDefault wp.metricsFile);
        # The relay's own keys in the first tier, so their events (the
        # profile relay-web shows) are never refused as a stranger's.
        allow = lib.genAttrs cfg.operators (_: lib.mkDefault (builtins.head wp.settings.tiers).name);
        strangers.links = lib.mkIf links.enable {
          kinds = lib.mkDefault links.kinds;
          signalsFile = lib.mkDefault signalsFile;
          queueSocket = lib.mkDefault queueSocket;
        };
      }
    ];

    # A script, not a command with arguments: strfry restarts the plugin when
    # the plugin file changes, and a new config is a new script.
    services.strfry.settings.relay.writePolicy.plugin = "${pluginScript}";

    # The metrics files' directories (node_exporter's textfile directory),
    # owned by strfry, the user of both the plugin and relay-signals, which
    # write a temp file there and rename it.
    systemd.tmpfiles.rules = map (d: "d ${d} 0755 strfry strfry -") (
      lib.unique (
        map dirOf (
          lib.optional (wp.metricsFile != null) wp.metricsFile
          ++ lib.optional (links.enable && links.metricsFile != null) links.metricsFile
        )
      )
    );

    systemd.services.strfry = {
      # strfry runs the plugin as `sh -c <plugin>` via posix_spawnp, so sh
      # must be on the unit's PATH (NixOS units don't have it).
      path = [ pkgs.bash ];
      serviceConfig.ReadWritePaths = lib.mkIf (wp.metricsFile != null) [ (dirOf wp.metricsFile) ];
    };

    systemd.services.relay-signals = lib.mkIf links.enable {
      description = "Real-user signals (relay lists, zaps) for strfry-policy";
      wantedBy = [ "multi-user.target" ];
      after = [
        "strfry.service"
        "network-online.target"
      ];
      wants = [ "network-online.target" ];
      serviceConfig = hardening // {
        ExecStart = utils.escapeSystemdExecArgs (
          [
            (lib.getExe' wp.package "relay-signals")
            "-file"
            signalsFile
            "-socket"
            queueSocket
            "-strfry"
            "${strfryBin} --config=${strfryConfigFile}"
            "-scan-every"
            links.scanEvery
            "-indexers"
            (lib.concatStringsSep "," links.indexers)
            "-zap-relays"
            (lib.concatStringsSep "," links.zapRelays)
          ]
          ++ lib.optionals (links.metricsFile != null) [
            "-metrics-file"
            links.metricsFile
          ]
        );
        Restart = "always";
        RestartSec = 5;
        # strfry's user: `strfry scan` opens the LMDB environment (its lock
        # file), and the plugin, run by strfry, connects to the socket.
        User = "strfry";
        Group = "strfry";
        StateDirectory = "relay-signals";
        StateDirectoryMode = "0755";
        RuntimeDirectory = "relay-signals";
        RuntimeDirectoryMode = "0750";
        ReadWritePaths = [ strfryDb ] ++ lib.optional (links.metricsFile != null) (dirOf links.metricsFile);
        UMask = "0022";
      };
    };
  };
}
