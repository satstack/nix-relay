# Blossom blob server (hzrd149/blossom-server) behind the relay host's Caddy.
#
# The service itself comes from upstream's NixOS module (services.blossom-server,
# imported by modules/default.nix); this wrapper picks safe defaults and adds a
# Caddy site block. Anything in services.blossom-server.settings can still be
# set directly on the host.
#
# With `gate.enable`, uploads are admitted by web-of-trust tier instead
# (docs/blossom.md): Caddy asks blossom-gate before every PUT.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.nixRelay.blossom;
  gate = cfg.gate;
  prune = cfg.prune;
  relayCfg = config.services.nixRelay;
  blossomSettings = config.services.blossom-server.settings;
  stateDir = "/var/lib/blossom-server";
  lookupUrl = relayCfg.web.wot.url;

  # blossom-prune deletes through the admin API, which is on blossom-server's
  # own port: answer it only on localhost. Caddy's path matcher ignores case.
  adminHandlers = lib.optionalString prune.enable ''
    @blossomAdmin path /admin /admin/*
    respond @blossomAdmin 404
  '';

  gateHandlers = lib.optionalString gate.enable ''
    # blossom-gate admits writes by web-of-trust tier. Every PUT goes through
    # it, so no path spelling reaches an upload handler unchecked; HEAD only for
    # the BUD-06 preflights. forward_auth sends a bodiless GET, so the PUT's
    # size and type travel in headers Caddy sets (overwriting client values).
    @blossomGated {
        method PUT
    }
    @blossomPreflight {
        method HEAD
        path /upload /media
    }
    forward_auth @blossomGated 127.0.0.1:${toString gate.port} {
        uri /check
        header_up X-Gate-Content-Length {http.request.header.Content-Length}
        header_up X-Gate-Content-Type {http.request.header.Content-Type}
    }
    forward_auth @blossomPreflight 127.0.0.1:${toString gate.port} {
        uri /check
    }
  '';

  caddySiteBlock = ''
    ${cfg.domain} {
        ${cfg.caddy.extraHandlers}
        ${adminHandlers}
        ${gateHandlers}
        # blossom-server (it answers CORS itself, as BUD-01 requires)
        reverse_proxy http://${blossomSettings.host}:${toString blossomSettings.port}
    }
  '';

  # The landing page in relay-web's colours (dark only; no toggle): its
  # Tailwind v3 greys become relay-web's neutrals, blue (buttons, progress,
  # focus) the accent and purple the second accent, and the header bar gets
  # relay-web's look. landing.patch puts this in a <style> after styles.css,
  # so these rules win at equal specificity.
  landingCss =
    let
      inherit (cfg.landing.theme) accent accent2;
      neutral = {
        "100" = "#f5f5f5";
        "200" = "#e5e5e5";
        "300" = "#d4d4d4";
        "400" = "#a3a3a3";
        "500" = "#737373";
        "600" = "#525252";
        "700" = "#404040";
        "800" = "#262626";
        "900" = "#121212"; # relay-web's cards: neutral-900 at 60% on neutral-950
        "950" = "#0a0a0a";
      };
      greys = lib.concatStrings (
        lib.mapAttrsToList (n: c: ''
          .bg-gray-${n},.hover\:bg-gray-${n}:hover{background-color:${c}}
          .text-gray-${n},.hover\:text-gray-${n}:hover{color:${c}}
          .border-gray-${n},.hover\:border-gray-${n}:hover,.focus\:border-gray-${n}:focus{border-color:${c}}
          .placeholder-gray-${n}::placeholder{color:${c}}
          .focus\:ring-gray-${n}:focus{--tw-ring-color:${c}}
        '') neutral
      );
      tint = c: pct: "color-mix(in oklab, ${c} ${toString pct}%, #0a0a0a)";
    in
    ''
      :root{--accent:${accent};--accent2:${accent2};color-scheme:dark}
      ${greys}
      .bg-blue-600,.bg-blue-500{background-color:var(--accent)}
      .bg-blue-600.text-white{color:#0a0a0a}
      .hover\:bg-blue-500:hover{background-color:color-mix(in oklab, var(--accent) 85%, white)}
      .border-blue-500{border-color:var(--accent)}
      .bg-blue-950{background-color:${tint "var(--accent)" 12}}
      .bg-blue-900{background-color:${tint "var(--accent)" 22}}
      .text-blue-300,.text-amber-300{color:var(--accent)}
      .accent-blue-500{accent-color:var(--accent)}
      .bg-purple-900{background-color:${tint "var(--accent2)" 25}}
      .text-purple-300{color:color-mix(in oklab, var(--accent2) 70%, white)}
      .text-white{color:#f5f5f5}
      body a{text-underline-offset:2px}
      :focus-visible{outline:2px solid var(--accent);outline-offset:2px}
      ::selection{background:color-mix(in oklab, var(--accent) 30%, transparent)}

      .bs-stripe{height:4px;background:linear-gradient(to right,var(--accent),var(--accent),var(--accent2))}
      .bs-header{border-bottom:1px solid rgb(38 38 38/.8)}
      .bs-header-inner{max-width:64rem;margin:0 auto;display:flex;align-items:center;gap:1rem;padding:.75rem 1rem}
      .bs-brand{display:flex;min-width:0;align-items:center;gap:.625rem;font-weight:600;letter-spacing:-.025em;color:#f5f5f5;text-decoration:none}
      .bs-icon{width:1.75rem;height:1.75rem;flex-shrink:0;border-radius:.375rem}
      .bs-initial{display:grid;place-items:center;font-size:.875rem;color:var(--accent);background:color-mix(in oklab, var(--accent) 15%, transparent)}
      .bs-name{display:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
      .bs-nav{margin-left:auto;display:flex;align-items:center;gap:.25rem;font-size:.875rem;line-height:1.25rem}
      .bs-link{border-radius:.375rem;padding:.375rem .625rem;color:#a3a3a3;text-decoration:none;transition:color .15s,background-color .15s}
      .bs-link:hover{color:#f5f5f5}
      .bs-current,.bs-current:hover{background:#262626;color:#f5f5f5}
      @media (min-width:640px){.bs-header-inner{padding:.75rem 1.5rem}.bs-name{display:inline}}
    '';

  # The site the server belongs to: its domain minus the first label
  # (blossom.example.com -> example.com).
  domainLabels = lib.splitString "." cfg.domain;
  parentSite = if lib.length domainLabels > 2 then lib.concatStringsSep "." (lib.tail domainLabels) else cfg.domain;

  linkType = lib.types.submodule {
    options = {
      title = lib.mkOption { type = lib.types.str; };
      url = lib.mkOption { type = lib.types.str; };
      current = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "This page's own link, highlighted.";
      };
    };
  };

  # blossom-server's own cap: the largest any tier may upload. The gate holds
  # each tier to its own `maxSize`.
  serverMaxSize =
    if gate.enable then
      lib.foldl' lib.max cfg.maxBlobSize (map (t: t.maxSize) (lib.filter (t: t.maxSize != null) gate.tiers))
    else
      cfg.maxBlobSize;

  firstTier = (lib.head gate.tiers).name;
  # Allow-listed keys in the first tier keep their blobs (nearly) forever.
  keepForever = lib.attrNames (lib.filterAttrs (_: t: t == firstTier) gate.allow);

  gateConfig = pkgs.writeText "blossom-gate.json" (
    builtins.toJSON {
      listen = "127.0.0.1:${toString gate.port}";
      snapshotFile = if gate.snapshotFile == null then "" else gate.snapshotFile;
      database = blossomSettings.database.path;
      storageDir = blossomSettings.storage.local.dir;
      maxBlobSize = blossomSettings.upload.maxSize or (2 * 1024 * 1024 * 1024);
      inherit (gate) staleAfter pollInterval;
      inherit (gate) allow deny;
      # Named in refusals: relay-web's lookup, when the relay is on this host.
      lookupUrl = if lookupUrl == null then "" else lookupUrl;
      tiers = map (t: {
        inherit (t) name types maxDiskUsedPercent;
        quota = t.quota;
        maxSize = if t.maxSize == null then cfg.maxBlobSize else t.maxSize;
        match = if t.match == null then null else lib.filterAttrs (_: v: v != null) t.match;
      }) gate.tiers;
    }
  );

  adminEnv = "${stateDir}/admin.env";

  pruneConfig = pkgs.writeText "blossom-prune.json" (
    builtins.toJSON {
      snapshotFile = if gate.snapshotFile == null then "" else gate.snapshotFile;
      database = blossomSettings.database.path;
      adminUrl = "http://${blossomSettings.host}:${toString blossomSettings.port}/admin/api";
      adminUser = "blossom-prune";
      relayUrl = if prune.relayUrl == null then "" else prune.relayUrl;
      inherit (prune)
        avatarFields
        strangerKeep
        smallSize
        sizeExponent
        minKeep
        dryRun
        ;
      budget = if prune.budget == null then 0 else prune.budget;
      inherit (gate) allow deny;
      tiers = map (t: {
        inherit (t) name keep;
        match = if t.match == null then null else lib.filterAttrs (_: v: v != null) t.match;
      }) gate.tiers;
    }
  );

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
                type = lib.types.nullOr (
                  lib.types.enum [
                    "active"
                    "inactive"
                  ]
                );
                default = null;
                description = "Snapshot `status`. null matches any; `leaked` never matches.";
              };
              topByPpr = lib.mkOption {
                type = lib.types.nullOr lib.types.ints.unsigned;
                default = null;
                description = ''
                  Only the best N matching keys by `ppr` that no earlier tier
                  took. Allow- and deny-listed keys don't take a slot.
                '';
              };
            };
          }
        );
        default = null;
        description = "Which snapshot rows belong to the tier. null: members only through `allow`.";
      };
      quota = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.ints.unsigned lib.types.str);
        default = null;
        example = "5G";
        description = ''
          Bytes a key may have stored: a number, or a string with a decimal
          unit (`"100M"`, `"5G"`). null is unlimited.
        '';
      };
      maxSize = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        example = 210000000;
        description = ''
          Largest blob in bytes the tier may upload. null is `maxBlobSize`.
          blossom-server's own limit is raised to the largest tier's, so
          `/mirror` (size unknown until fetched) is bounded by that: keep
          tiers that may mirror (types `"*"`) at the largest.
        '';
      };
      types = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "*" ];
        example = [ "image/*" ];
        description = ''
          MIME types the tier may upload. Only tiers with `"*"` may use
          `/mirror`, whose type isn't known until the server fetches it.
        '';
      };
      maxDiskUsedPercent = lib.mkOption {
        type = lib.types.numbers.between 1 100;
        default = 100;
        description = ''
          Refuse the tier's uploads (507) once the blob filesystem is fuller
          than this. Lower tiers stop first as the disk fills.
        '';
      };
      keep = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "180d";
        example = "730d";
        description = ''
          blossom-prune: how long after last access the tier's blobs up to
          `prune.smallSize` are kept (`"180d"`, `"72h"`); larger blobs for
          less (`prune.sizeExponent`). A blob is judged by its most trusted
          owner. null keeps them forever.
        '';
      };
    };
  };
in
{
  options.services.nixRelay.blossom = {
    enable = lib.mkEnableOption "a Blossom blob server (hzrd149/blossom-server) behind Caddy";

    domain = lib.mkOption {
      type = lib.types.str;
      example = "blossom.example.com";
      description = ''
        Public hostname of the blob server. Caddy serves it, and blob descriptor
        URLs use it (blossom-server's `publicDomain`).
      '';
    };

    caddy = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Append a Caddy site block for `domain` that proxies to blossom-server.";
          };

          extraHandlers = lib.mkOption {
            type = lib.types.lines;
            default = "";
            description = "Extra Caddy directives placed before the reverse proxy.";
          };
        };
      };
      default = { };
      description = "Caddy integration for the Blossom server.";
    };

    landing = {
      theme = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Restyle blossom-server's landing page in relay-web's colours (dark only) and show `header`.";
        };
        accent = lib.mkOption {
          type = lib.types.str;
          default = config.services.nixRelay.web.theme.accent;
          defaultText = lib.literalExpression "config.services.nixRelay.web.theme.accent";
          description = "Main accent (#rrggbb): buttons, progress, focus, the notice heading.";
        };
        accent2 = lib.mkOption {
          type = lib.types.str;
          default = config.services.nixRelay.web.theme.accent2;
          defaultText = lib.literalExpression "config.services.nixRelay.web.theme.accent2";
          description = "Second accent (#rrggbb): the header stripe, the signing badge.";
        };
      };

      header = {
        name = lib.mkOption {
          type = lib.types.str;
          default = parentSite;
          defaultText = lib.literalMD "`domain` without its first label";
          description = "Site name in the header bar, linked to `url`.";
        };
        url = lib.mkOption {
          type = lib.types.str;
          default = "https://${cfg.landing.header.name}/";
          defaultText = lib.literalExpression ''"https://''${header.name}/"'';
        };
        icon = lib.mkOption {
          type = lib.types.str;
          default = "https://${cfg.landing.header.name}/favicon.ico";
          defaultText = lib.literalExpression ''"https://''${header.name}/favicon.ico"'';
          description = "Icon URL; empty shows the name's initial.";
        };
        links = lib.mkOption {
          type = lib.types.listOf linkType;
          default =
            let
              site = lib.removeSuffix "/" cfg.landing.header.url;
            in
            [
              {
                title = "Relay";
                url = "${site}/";
              }
            ]
            # relay-web on this host for the same site: it has /apps (Blossom's tile).
            ++ lib.optional (config.services.nixRelay.web.enable && config.services.nixRelay.relayName == cfg.landing.header.name) {
              title = "Apps";
              url = "${site}/apps";
            }
            ++ [
              {
                title = "Blossom";
                url = "/";
                current = true;
              }
            ];
          defaultText = lib.literalMD "Relay (and Apps, when relay-web runs here for the same site), then Blossom";
          description = "Header links, as relay-web's nav.";
        };
      };
    };

    gate = {
      enable = lib.mkEnableOption ''
        blossom-gate: upload quotas by web-of-trust tier (docs/blossom.md).
        Needs the Caddy site block (`caddy.enable`); blossom-server must only
        be reachable through Caddy, which it is on its default 127.0.0.1'';

      package = lib.mkOption {
        type = lib.types.package;
        description = "The relay-policy package (blossom-gate).";
      };

      port = lib.mkOption {
        type = lib.types.port;
        default = 3010;
        description = "Localhost port for the gate (`/check` for Caddy, `/metrics` for Prometheus).";
      };

      snapshotFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/var/lib/frenometer/wot.tsv";
        description = ''
          Web-of-trust snapshot (docs/wot.md "Snapshot input"), reloaded when
          it changes. Must be readable by any user. null: only `allow` can
          upload. Until a good snapshot loads, everyone else gets 503.
        '';
      };

      pollInterval = lib.mkOption {
        type = lib.types.str;
        default = "30s";
        description = "How often (Go duration) to check the snapshot file for changes.";
      };

      staleAfter = lib.mkOption {
        type = lib.types.str;
        default = "336h";
        description = ''
          Age (Go duration) after which the snapshot is reported stale (log,
          `blossom_gate_snapshot_stale`). It keeps being used.
        '';
      };

      allow = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" = "tier0";
        };
        description = "Static pubkey (hex) → tier name. Beats the snapshot, not `deny` or a leaked key.";
      };

      deny = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Pubkeys (hex) that may never upload.";
      };

      tiers = lib.mkOption {
        type = lib.types.nonEmptyListOf tierType;
        description = "Tiers, first match wins. The defaults are docs/blossom.md's.";
        default = [
          {
            name = "tier0";
            match.hop = 0;
            quota = null;
            maxSize = 210000000;
            types = [ "*" ];
            maxDiskUsedPercent = 100;
            keep = null;
          }
          {
            name = "hop1";
            match.hop = 1;
            quota = "5G";
            maxSize = 210000000;
            types = [ "*" ];
            maxDiskUsedPercent = 95;
            keep = "730d";
          }
          {
            name = "hop2-top";
            match = {
              hop = 2;
              status = "active";
              topByPpr = 2000;
            };
            quota = "1G";
            types = [
              "image/*"
              "video/*"
              "audio/*"
            ];
            maxDiskUsedPercent = 85;
            keep = "365d";
          }
          {
            name = "hop2";
            match = {
              hop = 2;
              status = "active";
            };
            quota = "100M";
            types = [
              "image/*"
              "video/*"
              "audio/*"
            ];
            maxDiskUsedPercent = 70;
            keep = "180d";
          }
          {
            name = "hop2-inactive";
            match = {
              hop = 2;
              status = "inactive";
            };
            quota = "10M";
            types = [ "image/*" ];
            maxDiskUsedPercent = 70;
            keep = "90d";
          }
        ];
      };

      retention = lib.mkOption {
        type = lib.types.str;
        default = "1 year";
        description = ''
          blossom-server expiration for every blob, counted from last access.
          Blobs owned by a key allow-listed into the first tier are kept 100
          years. Sets `storage.rules` with mkDefault. Unused with `prune`,
          which sets one 100-year rule and decides itself.
        '';
      };
    };

    maxBlobSize = lib.mkOption {
      type = lib.types.ints.positive;
      default = 21000000;
      description = ''
        Largest blob in bytes, for /upload, /mirror and the /media input
        (blossom-server's `upload.maxSize` and `media.maxSize`, set with
        mkDefault). Upstream's defaults are 2 GiB and 1 GiB. With `gate`,
        the limit for tiers without their own `maxSize`; blossom-server's
        is then the largest of these.
      '';
    };

    prune = {
      enable = lib.mkEnableOption ''
        blossom-prune: delete blobs by size, web-of-trust tier and last
        access, keeping web-of-trust profile pictures forever (docs/blossom.md
        "Pruning"). Uses `gate`'s tiers (with their `keep`) and snapshot, and
        turns on blossom-server's admin API on localhost to delete'';

      package = lib.mkOption {
        type = lib.types.package;
        default = gate.package;
        defaultText = lib.literalExpression "gate.package";
        description = "The relay-policy package (blossom-prune).";
      };

      dryRun = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Log what would be deleted, delete nothing.";
      };

      onCalendar = lib.mkOption {
        type = lib.types.str;
        default = "*-*-* 05:15:00";
        description = "systemd OnCalendar expression for the run.";
      };

      smallSize = lib.mkOption {
        type = lib.types.either lib.types.ints.unsigned lib.types.str;
        default = "2.1M";
        description = ''
          Blobs up to this size are kept their tier's full `keep`. A larger
          blob is kept `keep × (smallSize / size)^sizeExponent`: with the
          default exponent 1, a 21 MB blob a tenth as long.
        '';
      };

      sizeExponent = lib.mkOption {
        type = lib.types.numbers.nonnegative;
        default = 1;
        description = "How much faster large blobs go; 0 ignores size.";
      };

      minKeep = lib.mkOption {
        type = lib.types.str;
        default = "1d";
        description = "No blob is kept shorter than this, however large.";
      };

      strangerKeep = lib.mkOption {
        type = lib.types.str;
        default = "30d";
        description = ''
          Keep for blobs no owner of which has a tier any more (dropped out
          of the web of trust, denied or leaked) and ownerless blobs, before
          the size factor.
        '';
      };

      budget = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.ints.unsigned lib.types.str);
        default = null;
        example = "200G";
        description = ''
          Most blob bytes to keep. Over it, after the expired blobs, the ones
          furthest through their keep go first (age / keep), so large blobs
          of less trusted keys before small ones of trusted keys. Never blobs
          kept forever or profile pictures. null: no budget.
        '';
      };

      relayUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = if relayCfg.enable then "ws://127.0.0.1:${toString relayCfg.port}" else null;
        defaultText = lib.literalMD "this host's strfry, when `services.nixRelay` runs here";
        description = ''
          Relay to read the web-of-trust keys' kind 0 from. A run that can't
          read them all deletes nothing. null turns profile-picture protection
          off.
        '';
      };

      avatarFields = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "picture" ];
        example = [
          "picture"
          "banner"
        ];
        description = "kind 0 fields whose Blossom URL (`/<sha256>[.ext]`) marks a blob to keep forever.";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = gate.enable -> cfg.caddy.enable;
            message = "services.nixRelay.blossom.gate needs caddy.enable: Caddy is what asks the gate.";
          }
        ];

        services.blossom-server = {
          enable = true;
          settings = {
            publicDomain = lib.mkDefault cfg.domain;
            # Closed until configured. Upstream lets any nostr key upload; with
            # this on, only pubkeys named in a storage rule (`pubkeys` or
            # `nip05Domains`) may, and the upstream default rules name none.
            # The gate replaces this check when enabled.
            upload.requirePubkeyInRule = lib.mkDefault (!gate.enable);
            upload.maxSize = lib.mkDefault serverMaxSize;
            media.maxSize = lib.mkDefault serverMaxSize;
            # landing.patch: relay-web's colours and header bar.
            landing = lib.mkIf cfg.landing.theme.enable {
              css = lib.mkDefault landingCss;
              header = lib.mkDefault {
                inherit (cfg.landing.header) name url icon;
                links = map (l: { inherit (l) title url current; }) cfg.landing.header.links;
              };
            };
          };
        };

        # A fixed user instead of upstream's DynamicUser, so the gate can read
        # the database through the group.
        users.users.blossom-server = {
          isSystemUser = true;
          group = "blossom-server";
        };
        users.groups.blossom-server = { };
        systemd.services.blossom-server.serviceConfig = {
          DynamicUser = lib.mkForce false;
          User = "blossom-server";
          Group = "blossom-server";
          StateDirectoryMode = "0750";
          UMask = lib.mkForce "0027";
        };

        services.caddy.extraConfig = lib.mkIf cfg.caddy.enable (lib.mkAfter caddySiteBlock);
      }

      (lib.mkIf gate.enable {
        services.blossom-server.settings = {
          # Say who may upload before someone picks a file, rather than only
          # in the gate's refusal (landing-notice.patch). "" hides it.
          landing.noticeTitle = lib.mkDefault "Who can upload";
          landing.notice = lib.mkDefault (''
            Uploads are open to nostr keys in this server's web of trust: the keys
            the operator follows, and the keys they follow. Your quota and the file
            types you may upload depend on where your key sits in it; other keys are
            refused.
          ''
          + lib.optionalString (lookupUrl != null) ''

            See what your key gets at ${lookupUrl}
          ''
          + ''

            Anyone can download what's stored here. The web of trust is refreshed
            regularly, so a key that's refused today may be accepted later.
          '');
          media.requirePubkeyInRule = lib.mkDefault false;
          storage.rules = lib.mkDefault (
            if prune.enable then
              [
                {
                  type = "*";
                  expiration = "100 years";
                }
              ]
            else
              lib.optional (keepForever != [ ]) {
                type = "*";
                expiration = "100 years";
                pubkeys = keepForever;
              }
              ++ [
                {
                  type = "*";
                  expiration = gate.retention;
                }
              ]
          );
        };

        systemd.services.blossom-gate = {
          description = "Blossom upload gate (web-of-trust quotas)";
          wantedBy = [ "multi-user.target" ];
          after = [ "blossom-server.service" ];
          serviceConfig = {
            ExecStart = "${lib.getExe gate.package} -config ${gateConfig}";
            Restart = "always";
            RestartSec = 2;
            DynamicUser = true;
            SupplementaryGroups = [ "blossom-server" ];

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
      })

      (lib.mkIf prune.enable {
        assertions = [
          {
            assertion = gate.enable;
            message = "services.nixRelay.blossom.prune uses gate's tiers and snapshot: enable gate.";
          }
        ];

        # The admin API, for the pruner's deletes. Caddy answers /admin with
        # 404 (adminHandlers); the password is made on the host, never in Nix.
        services.blossom-server.settings.dashboard = {
          enabled = true;
          username = "blossom-prune";
          password = "\${BLOSSOM_ADMIN_PASSWORD}";
        };
        # Made once on the host by its own unit, so blossom-server can require
        # the file: without it the password would be the literal placeholder.
        systemd.services.blossom-admin-env = {
          description = "blossom-server admin password for blossom-prune";
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            User = "blossom-server";
            Group = "blossom-server";
            StateDirectory = "blossom-server";
            StateDirectoryMode = "0750";
            UMask = "0077";
          };
          script = ''
            if [ ! -s ${adminEnv} ]; then
              pw=$(head -c 32 /dev/urandom | base64 -w0 | tr -d '/+=')
              printf 'BLOSSOM_ADMIN_PASSWORD=%s\n' "$pw" > ${adminEnv}.tmp
              mv ${adminEnv}.tmp ${adminEnv}
            fi
          '';
        };
        systemd.services.blossom-server = {
          requires = [ "blossom-admin-env.service" ];
          after = [ "blossom-admin-env.service" ];
          serviceConfig.EnvironmentFile = lib.mkForce (
            lib.optional (
              config.services.blossom-server.environmentFile != null
            ) config.services.blossom-server.environmentFile
            ++ [ adminEnv ]
          );
        };

        systemd.services.blossom-prune = {
          description = "Delete blobs by size and web-of-trust tier (blossom-prune)";
          after = [
            "blossom-server.service"
          ]
          ++ lib.optional relayCfg.enable "strfry.service";
          requires = [ "blossom-server.service" ];
          serviceConfig = {
            Type = "oneshot";
            ExecStart = "${lib.getExe' prune.package "blossom-prune"} -config ${pruneConfig}";
            EnvironmentFile = adminEnv;
            DynamicUser = true;
            SupplementaryGroups = [ "blossom-server" ];
            Nice = 19;
            IOSchedulingClass = "idle";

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

        systemd.timers.blossom-prune = {
          wantedBy = [ "timers.target" ];
          timerConfig = {
            OnCalendar = prune.onCalendar;
            Persistent = true;
          };
        };
      })
    ]
  );
}
