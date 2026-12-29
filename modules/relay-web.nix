# relay-web: the relay's own web pages in place of strfry's stock page
# (docs/relay-web.md). With `web.enable`, the relay's Caddy site sends
# websockets and NIP-11 to read-gate/strfry as before, and every other
# request to relay-web.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixRelay;
  web = cfg.web;
  settingsFormat = pkgs.formats.json { };

  # Caddy site addresses → relay URLs: http://host is a plain test site.
  relayURL =
    h:
    if lib.hasPrefix "http://" h then
      "ws://" + lib.removePrefix "http://" h
    else if lib.hasPrefix "https://" h then
      "wss://" + lib.removePrefix "https://" h
    else
      "wss://" + h;
  # The same for web pages.
  siteURL = h: if lib.hasPrefix "http://" h || lib.hasPrefix "https://" h then h else "https://" + h;
  virtualHosts = if cfg.virtualHosts != [ ] then cfg.virtualHosts else [ cfg.relayName ];

  autoApps = lib.optional cfg.blossom.enable {
    name = "Blossom";
    url = siteURL cfg.blossom.domain;
    description =
      if cfg.blossom.gate.enable then
        "Media uploads for keys in this relay's web of trust; anyone can download"
      else
        "Media server for this relay (Blossom)";
    icon = null;
  };

  stripNulls = lib.filterAttrs (_: v: v != null);

  # The status page reads the host's own Prometheus (docs/relay-web.md,
  # "Status"). The module adds the scrape jobs it needs: strfry's is
  # strfry-relay.nix's; read-gate and strfry-policy are added here.
  status = web.status;
  statusOn = status.enable && status.prometheus != null;
  localProm = config.services.prometheus;
  nodeExporter = config.services.prometheus.exporters.node;
  scrapeReadGate =
    statusOn && localProm.enable && cfg.readGate.enable && cfg.readGate.metricsPort != null;
  # strfry-policy can't hold a port (strfry starts it): its counters reach
  # Prometheus through node_exporter's textfile collector.
  nodeExporterHost =
    if
      lib.elem nodeExporter.listenAddress [
        ""
        "0.0.0.0"
        "::"
        "[::]"
      ]
    then
      "127.0.0.1"
    else
      nodeExporter.listenAddress;
  scrapePolicy =
    statusOn
    && localProm.enable
    && cfg.writePolicy.enable
    && cfg.writePolicy.metricsFile != null
    && nodeExporter.enable;

  # /policies (docs/relay-web.md, "Policies"): each enabled module's
  # settings, minus who is in which tier (allow, deny, the snapshot) and
  # plumbing (files, sockets). relay-web decodes them strictly, so a setting
  # it doesn't describe fails the build check below instead of going unsaid.
  wps = cfg.writePolicy.settings;
  gate = cfg.readGate;
  metered = gate.enable && gate.metered.enable && !gate.metered.dryRun;
  rts = cfg.retention.settings;
  tierMatch = t: lib.optionalAttrs ((t.match or null) != null) { match = lib.filterAttrs (_: v: v != null) t.match; };
  policies = lib.optionalAttrs web.policies.enable (
    {
      intro = if web.policies.intro == null then "" else "${web.policies.intro}";
    }
    // lib.optionalAttrs cfg.writePolicy.enable {
      write =
        removeAttrs wps [
          "allow"
          "deny"
          "snapshotFile"
          "pollInterval"
          "staleAfter"
          "metricsFile"
        ]
        // lib.optionalAttrs (wps ? strangers) {
          strangers =
            wps.strangers
            // lib.optionalAttrs ((wps.strangers.links or null) != null) {
              links = { inherit (wps.strangers.links) kinds; };
            };
        };
    }
    // lib.optionalAttrs gate.enable {
      read = {
        inherit (gate) dryRun;
        bulk =
          if gate.bulk.enable then
            { inherit (gate.bulk) burstBytes perMinuteBytes refuseAnonymousAll dryRun; }
          else
            null;
        tor = if gate.tor.enable then { inherit (gate.tor) requireTier dryRun; } else null;
        metered =
          if gate.metered.enable then
            { inherit (gate.metered) kinds bytesPerSat dryRun; }
          else
            null;
        tiers = map (t: { inherit (t) name firehose bulk; } // tierMatch t) gate.tiers;
      };
    }
    // lib.optionalAttrs cfg.retention.enable {
      retention = {
        budget = rts.budget or 0;
        # data.mdb bytes per byte of event JSON: the page turns the budget
        # into events with it.
        ratio = rts.ratio or 0;
        dryRun = rts.dryRun or false;
        classes = rts.classes or [ ];
        tiers = map (t: { inherit (t) name; } // tierMatch t) (rts.tiers or [ ]);
      };
    }
  );

  # /wot (docs/relay-web.md, "Web of trust"): who each module puts in which tier, for looking up
  # one key. relay-web evaluates them as the modules do, each by itself: a key
  # on the write policy's allow list can be a stranger to read-gate. A module
  # that reads another snapshot is left out of the answers.
  wotSnapshot = wps.snapshotFile or "";
  membership = c: {
    tiers = map (t: { inherit (t) name; } // tierMatch t) c.tiers;
    allow = c.allow or { };
    deny = c.deny or [ ];
  };
  wot = {
    snapshotFile = wotSnapshot;
    inherit (web.wot) cadence;
    write = membership wps;
    read = if gate.enable && gate.snapshotFile == wotSnapshot then membership gate else null;
    retention =
      if cfg.retention.enable && (rts.snapshotFile or "") == wotSnapshot then membership rts else null;
    # The Blossom server on this host: what the key may upload there. Its
    # limits are blossom-gate's own (blossom.nix); /policies hasn't got them.
    blossom =
      let
        inherit (cfg) blossom;
      in
      if blossom.enable && blossom.gate.enable && blossom.gate.snapshotFile == wotSnapshot then
        membership blossom.gate
        // {
          url = siteURL blossom.domain;
          limits = map (t: {
            inherit (t) name quota types;
            maxSize = if t.maxSize == null then blossom.maxBlobSize else t.maxSize;
          }) blossom.gate.tiers;
        }
      else
        null;
  };

  webConfig = settingsFormat.generate "relay-web.json" (
    {
      listen = "127.0.0.1:${toString web.port}";
      # strfry itself, not read-gate: NIP-11 and the profile subscription
      # are relay-web's own reads.
      strfry = "http://127.0.0.1:${toString cfg.port}";
      siteName = cfg.relayInfo.name;
      relayURLs = map relayURL virtualHosts;
      onionURLs = lib.optionals (cfg.readGate.enable && cfg.readGate.tor.enable) (
        map (h: "ws://${h}") cfg.readGate.tor.onionHosts
      );
      theme = {
        inherit (web.theme) accent accent2 defaultMode;
      };
      admin = {
        inherit (web.admin) admins notice;
        contact = map stripNulls web.admin.contact;
        support = stripNulls web.admin.support;
      };
      apps = map stripNulls ((lib.optionals web.autoApps autoApps) ++ web.apps);
      pages = map (p: {
        inherit (p) path title;
        file = "${p.file}";
      }) web.pages;
      inherit (web) nostrViewer home;
      inherit policies;
      wot = if web.wot.enable then wot else null;
      metering = if web.metering.enable then { inherit (gate.metered) kinds bytesPerSat mint; } else null;
      publications = lib.mapAttrsToList (name: p: {
        inherit name;
        inherit (p)
          title
          description
          author
          path
          dPrefix
          feed
          podcast
          language
          categories
          explicit
          ;
      }) web.publications;
      # "Max event" on the front page: strfry's limit, which follows the
      # write policy's (write-policy.nix). NIP-11 has no field for it.
      maxEventSize = config.services.strfry.settings.events.maxEventSize;
      status = lib.optionalAttrs statusOn {
        inherit (status) prometheus cacheSeconds panels;
        selectors = {
          strfry = ''job="${cfg.prometheus.jobName}"'';
          readGate = ''job="read-gate"'';
          writePolicy = ''job="strfry-policy"'';
        };
        # Colour order: anonymous, strangers, then the tiers as configured.
        classes = [
          "anonymous"
          "stranger"
        ]
        ++ map (t: t.name) cfg.readGate.tiers;
      };
    }
    // web.extraSettings
  );

  # A bad config (a colour, a page path, a missing file) fails the build
  # rather than the service.
  checkedConfig = pkgs.runCommand "relay-web-checked.json" { } ''
    ${lib.getExe web.package} -check -config ${webConfig}
    cp ${webConfig} $out
  '';

  contactType = lib.types.submodule {
    options = {
      label = lib.mkOption {
        type = lib.types.str;
        default = "Contact";
        example = "Email";
      };
      value = lib.mkOption {
        type = lib.types.str;
        example = "nostr@example.com";
        description = "Shown as is. An email address links with mailto:, an npub to `nostrViewer`.";
      };
      url = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Explicit link (https, mailto, nostr, matrix, xmpp).";
      };
    };
  };

  appType = lib.types.submodule {
    options = {
      name = lib.mkOption { type = lib.types.str; };
      url = lib.mkOption {
        type = lib.types.str;
        description = "http(s) link.";
      };
      description = lib.mkOption {
        type = lib.types.str;
        default = "";
      };
      icon = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Image URL (https); null shows the name's initial.";
      };
    };
  };

  publicationType = lib.types.submodule (
    { name, ... }:
    {
      options = {
        title = lib.mkOption {
          type = lib.types.str;
          default = name;
          description = "Nav label and title until the author's kind 10154 gives one.";
        };
        description = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "Used until the author's kind 10154 gives one.";
        };
        author = lib.mkOption {
          type = lib.types.str;
          example = "npub1…";
          description = "The publishing key (hex or npub): its kinds 30023, 54, 10154 and 5 are read from strfry.";
        };
        path = lib.mkOption {
          type = lib.types.str;
          default = "/${name}";
          defaultText = lib.literalExpression ''"/<name>"'';
          description = ''
            Where the pages live. Podcast GUIDs derive from the feed URL, so
            don't move it once a feed is out.
          '';
        };
        dPrefix = lib.mkOption {
          type = lib.types.str;
          default = "";
          example = "last-week-";
          description = "Only kind 30023s whose d tag starts with this; the rest of the d tag is the issue's slug.";
        };
        feed = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Serve <path>/feed.xml, RSS with the full issues.";
        };
        podcast = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Serve <path>/podcast.xml from the issues' audio, episodes (kind 54) and show (kind 10154).";
        };
        language = lib.mkOption {
          type = lib.types.str;
          default = "en";
        };
        categories = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ "Technology" ];
          description = "itunes:category values for the podcast feed.";
        };
        explicit = lib.mkOption {
          type = lib.types.bool;
          default = false;
        };
      };
    }
  );

  pageType = lib.types.submodule {
    options = {
      path = lib.mkOption {
        type = lib.types.str;
        example = "/about";
      };
      title = lib.mkOption {
        type = lib.types.str;
        description = "Nav label and page title.";
      };
      file = lib.mkOption {
        type = lib.types.path;
        description = "Markdown file. Raw HTML in it is dropped.";
      };
    };
  };
in
{
  options.services.nixRelay.web = {
    enable = lib.mkEnableOption ''
      relay-web, the relay's own web pages in place of strfry's stock page:
      relay info with admin details, app tiles, the relay's policies,
      operator pages (docs/relay-web.md)'';

    package = lib.mkOption {
      type = lib.types.package;
      description = "The relay-web package.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 8090;
      description = "Localhost port relay-web listens on; Caddy proxies to it.";
    };

    theme = {
      accent = lib.mkOption {
        type = lib.types.str;
        default = "#60a5fa";
        example = "#f7931a";
        description = "Main accent (#rrggbb): links, highlights, the primary relay URL.";
      };
      accent2 = lib.mkOption {
        type = lib.types.str;
        default = "#a1a1aa";
        example = "#8b5cf6";
        description = "Second accent (#rrggbb): the header gradient, Tor badges, quotes.";
      };
      defaultMode = lib.mkOption {
        type = lib.types.enum [
          "dark"
          "light"
        ];
        default = "dark";
        description = "Mode for visitors who haven't picked one with the toggle.";
      };
    };

    admin = {
      admins = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = cfg.operators;
        defaultText = lib.literalExpression "config.services.nixRelay.operators";
        description = ''
          Admin pubkeys (hex or npub), shown with their kind 0 profiles from
          the relay. Keys listed here but not in `operators` are shown only,
          not protected by the write policy and retention.
        '';
      };
      contact = lib.mkOption {
        type = lib.types.listOf contactType;
        default = [ { value = cfg.relayInfo.contact; } ];
        defaultText = lib.literalExpression "[ { value = config.services.nixRelay.relayInfo.contact; } ]";
        description = "Contact channels on the info page.";
      };
      notice = lib.mkOption {
        type = lib.types.lines;
        default = "";
        example = "Planned maintenance **Sunday 01:00 UTC**, about five minutes offline.";
        description = "Markdown shown at the top of the info page; empty hides it.";
      };
      support = {
        lightning = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          example = "tips@example.com";
          description = "Lightning address for supporting the relay.";
        };
      };
    };

    autoApps = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Add tiles for services this module set runs (Blossom), before `apps`.";
    };

    apps = lib.mkOption {
      type = lib.types.listOf appType;
      default = [ ];
      example = lib.literalExpression ''
        [ { name = "Grafana"; url = "https://grafana.example.com"; description = "Relay dashboards"; } ]
      '';
      description = "App tiles, shown on the info page and at /apps.";
    };

    pages = lib.mkOption {
      type = lib.types.listOf pageType;
      default = [ ];
      example = lib.literalExpression ''[ { path = "/about"; title = "About"; file = ./about.md; } ]'';
      description = "Markdown pages, linked in the nav in this order.";
    };

    publications = lib.mkOption {
      type = lib.types.attrsOf publicationType;
      default = { };
      example = lib.literalExpression ''
        {
          lastweek = {
            title = "Last Week";
            author = "npub1…";
            dPrefix = "last-week-";
            podcast = true;
          };
        }
      '';
      description = ''
        Long-form feeds of one author's events, read live from strfry: an
        index, a page per issue with its audio and chapters, RSS and podcast
        feeds (docs/relay-web.md, "Publications").
      '';
    };

    home = lib.mkOption {
      type = lib.types.str;
      default = "info";
      example = "publication:lastweek";
      description = ''
        What / shows: "info" (relay info), or "publication:<name>": the
        latest issue, with relay info moved to /relay.
      '';
    };

    nostrViewer = lib.mkOption {
      type = lib.types.str;
      default = "https://njump.me/";
      description = "Prefix for links to npubs and other NIP-19 codes.";
    };

    policies = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          The /policies page: the rules of the write policy, read-gate and
          retention, in words and exact numbers, generated from their
          settings. Sections of disabled modules are left out; with none
          enabled and no `intro`, so is the page.
        '';
      };
      intro = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = lib.literalExpression "./terms.md";
        description = "Markdown shown above the generated rules: terms, contact, takedown requests. Raw HTML in it is dropped.";
      };
    };

    wot = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = cfg.writePolicy.enable && wotSnapshot != "";
        defaultText = lib.literalExpression "writePolicy.enable, with a snapshotFile in its settings";
        description = ''
          The /wot page: looks up whether a key is in the web of trust, why,
          and what the write policy, read-gate, retention and, if it runs on
          this host, Blossom give it, with counts per tier (docs/relay-web.md, "Web of
          trust"). Anyone can look up any key, blocked ones included; the allow and deny lists themselves aren't
          shown.
        '';
      };
      url = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = if cfg.enable && web.enable && web.wot.enable then "${siteURL (lib.head virtualHosts)}/wot" else null;
        defaultText = lib.literalMD "`/wot` on the relay's first hostname, when the page is on";
        description = ''
          The page's public address. The write policy, read-gate and
          blossom-gate name it when they refuse a key for its place in the
          web of trust, and Blossom's landing page links to it. null: none do.
        '';
      };
      cadence = lib.mkOption {
        type = lib.types.str;
        default = "about once a quarter";
        example = "about once a month";
        description = "How often the snapshot is rebuilt, as the page says it: \"It's rebuilt …\".";
      };
    };

    metering = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = metered;
        defaultText = lib.literalMD "whether read-gate charges for anything: `readGate.metered` is on and not a dry run";
        description = ''
          The /metering page: which kinds read-gate charges for, the price, and
          how to pay with ecash (docs/ecash.md).
        '';
      };
      url = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default =
          if cfg.enable && web.enable && web.metering.enable then
            "${siteURL (lib.head virtualHosts)}/metering"
          else
            null;
        defaultText = lib.literalMD "`/metering` on the relay's first hostname, when the page is on";
        description = ''
          The page's public address, which read-gate names when it first
          refuses a connection a metered kind. null: it doesn't.
        '';
      };
    };

    status = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = cfg.prometheus.enable;
        defaultText = lib.literalExpression "config.services.nixRelay.prometheus.enable";
        description = ''
          The /status page: kind mix, authenticated connections, write
          decisions, events stored and data served per day, bulk reads by
          class. Panels whose metrics aren't there are left out.
        '';
      };
      prometheus = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = if localProm.enable then "http://127.0.0.1:${toString localProm.port}" else null;
        defaultText = lib.literalExpression ''"http://127.0.0.1:''${config.services.prometheus.port}" when the local Prometheus is on'';
        description = ''
          The Prometheus HTTP API the page queries (the relay host's own; see
          docs/relay-web.md, "Status"). With the local one, the module adds
          scrape jobs for read-gate and for strfry-policy's counters.
        '';
      };
      cacheSeconds = lib.mkOption {
        type = lib.types.ints.between 10 86400;
        default = 300;
        description = "How often the panels are queried again; page views never reach Prometheus.";
      };
      panels = lib.mkOption {
        type = lib.types.listOf (
          lib.types.enum [
            "kinds"
            "connections"
            "decisions"
            "events"
            "served"
            "bulk"
          ]
        );
        default = [
          "kinds"
          "connections"
          "decisions"
          "events"
          "served"
          "bulk"
        ];
        description = "Panels to show. The page keeps its own layout order.";
      };
    };

    extraSettings = lib.mkOption {
      type = settingsFormat.type;
      default = { };
      description = "Merged over the generated JSON config (top-level keys replace).";
    };
  };

  config = lib.mkIf (cfg.enable && web.enable) {
    assertions = [
      {
        assertion = cfg.caddy.enable;
        message = "services.nixRelay.web needs caddy.enable: Caddy routes page requests to it.";
      }
      {
        assertion = web.wot.enable -> cfg.writePolicy.enable && wotSnapshot != "";
        message = "services.nixRelay.web.wot needs writePolicy.enable and writePolicy.settings.snapshotFile: it looks keys up in the write policy's tiers.";
      }
      {
        assertion = web.metering.enable -> metered;
        message = "services.nixRelay.web.metering says how to pay, so it needs readGate.metered with dryRun off.";
      }
    ];

    services.prometheus.scrapeConfigs = lib.mkAfter (
      lib.optional scrapeReadGate {
        job_name = "read-gate";
        scrape_interval = "60s";
        static_configs = [
          {
            targets = [ "127.0.0.1:${toString cfg.readGate.metricsPort}" ];
            labels.relay = cfg.relayName;
          }
        ];
      }
      ++ lib.optional scrapePolicy {
        job_name = "strfry-policy";
        scrape_interval = "60s";
        static_configs = [ { targets = [ "${nodeExporterHost}:${toString nodeExporter.port}" ]; } ];
        # Only the write policy's decisions: the rest of node_exporter is
        # for the operator's own monitoring.
        metric_relabel_configs = [
          {
            source_labels = [ "__name__" ];
            regex = "strfry_policy_decisions_total";
            action = "keep";
          }
        ];
      }
    );

    systemd.services.relay-web = {
      description = "relay-web: the relay's web pages";
      wantedBy = [ "multi-user.target" ];
      # Ordered after a local Prometheus so a deploy that restarts both
      # starts it first; the status loop also retries a failed refresh soon.
      after = [
        "network.target"
        "strfry.service"
      ]
      ++ lib.optional (statusOn && localProm.enable) "prometheus.service";
      wants = [ "strfry.service" ];
      # Parsing the web of trust snapshot would peak above MemoryHigh (68 MB
      # for 132,647 keys, then 30 MB); this keeps the peak under it.
      environment.GOMEMLIMIT = "48MiB";
      serviceConfig = {
        ExecStart = "${lib.getExe web.package} -config ${checkedConfig}";
        Restart = "on-failure";
        RestartSec = 5;
        DynamicUser = true;
        # Stateless: everything comes from strfry and the config. Small, so
        # it doesn't take page cache from strfry (docs/retention.md).
        MemoryHigh = "64M";
        MemoryMax = "128M";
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
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
        UMask = "0077";
      };
    };
  };
}
