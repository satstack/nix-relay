# strfry 1.1.3 with its version string set (nixpkgs builds omit git metadata, so golpe's
# pre-build.pl would write "no-git-commits" into build/app_git_version.h, which both NIP-11 and
# `strfry --version` read).
# 1.1.3 also builds with GCC 15 (NixOS 26.11): its golpe/hoytech-cpp includes <cstdint>,
# which 1.1.0 and nixpkgs' 1.0.4 lack.
pkgs:
pkgs.strfry.overrideAttrs (
  finalAttrs: old: {
    version = "1.1.3";
    src = pkgs.fetchFromGitHub {
      owner = "hoytech";
      repo = "strfry";
      tag = finalAttrs.version;
      hash = "sha256-27+m8snpT1LRRnOvykNxolvDDh1YXXEw1g0XcwXG3S4=";
      fetchSubmodules = true;
    };
    # Per-event and per-connection INFO lines (insert, duplicate, connect, disconnect, policy
    # block, NOTICE errors, negentropy steps, HTTP requests) move to debug (`--verbosity=1`),
    # and /metrics counts them instead: nostr_event_writes_total{result},
    # nostr_notice_errors_total{reason}, nostr_connections_{opened,closed}_total,
    # nostr_websocket_bytes_total{direction,stage}, nostr_http_requests_total. On a busy
    # relay those lines run to ~277k an hour, and the journal's page cache crowded out data.mdb
    # (docs/retention.md, "Why pruning lowers CPU and memory").
    #
    # `strfry export --after-lev-id=N` (events stored after levId N, the last levId on stderr)
    # and `strfry info` printing the most recent levId: compact-strfry-database compacts while
    # strfry runs, then replays what was written meanwhile (docs/retention.md, "Live compaction").
    patches = (old.patches or [ ]) ++ [
      ./strfry-quiet-logs-metrics.patch
      ./strfry-export-after-lev-id.patch
    ];
    postPatch = (old.postPatch or "") + ''
      substituteInPlace golpe/pre-build.pl \
        --replace-fail "\$gitVer = 'no-git-commits';" "\$gitVer = '${finalAttrs.version}';"
    '';
  }
)
