# Blossom

`blossom` runs [blossom-server](https://github.com/hzrd149/blossom-server), which stores images, video and other files for
Nostr clients, on its own hostname behind the same Caddy.

```nix
services.nixRelay.blossom = {
  enable = true;
  domain = "blossom.example.com";
};
```

**Nobody can upload yet.** blossom-server accepts uploads from any key by default, and this module turns that off. Either
use the gate below, or name keys in blossom-server's own rules:

```nix
services.blossom-server.settings.storage.rules = [
  { type = "*"; expiration = "1 year"; pubkeys = [ "<hex pubkey>" ]; }
];
```

Anyone can download. All of blossom-server's settings are in `services.blossom-server.settings`; its
[`config.example.yml`](https://github.com/hzrd149/blossom-server/blob/master/config.example.yml) explains them. Put secrets in
`services.blossom-server.environmentFile` and refer to them as `${NAME}`. Files and database are in `/var/lib/blossom-server`. The
module already imports blossom-server's own NixOS module, so don't import it again.

## The gate

`gate` admits uploads by [web of trust](wot.md) tier, with a quota for each:

```nix
services.nixRelay.blossom.gate = {
  enable = true;
  snapshotFile = "/var/lib/wot/wot.tsv";       # null: only `allow` can upload
  allow."<your hex pubkey>" = "tier0";
  deny = [ "<hex pubkey>" ];
};
```

| Tier | Who | Quota | Largest file | Types | Stops when the disk is |
|---|---|---|---|---|---|
| `tier0` | hop 0 | none | 210 MB | any | never |
| `hop1` | hop 1 | 5 GB | 210 MB | any | 95% full |
| `hop2-top` | hop 2, active, best 2000 by `ppr` | 1 GB | 21 MB | image, video, audio | 85% full |
| `hop2` | hop 2, active | 100 MB | 21 MB | image, video, audio | 70% full |
| `hop2-inactive` | hop 2, inactive | 10 MB | 21 MB | image | 70% full |

Everyone else is refused. `operators` aren't added here, so allow your own key if it isn't in the snapshot.

- **Change the tiers** with `gate.tiers`, which replaces the list. `hop2-top` needs the snapshot's `ppr` column. If yours
  doesn't have it, the snapshot is rejected, so set `gate.tiers` without that tier.
- **The quotas add up to more than your disk.** Few people use theirs. The last column protects the disk by stopping the
  lower tiers first.
- **`maxBlobSize`** (21 MB) is the limit for tiers without their own `maxSize`.
- **Types are what the client says they are.** Nobody looks inside the file.
- **Mirroring** (`PUT /mirror`) is for tiers that may upload any type, because the size and type aren't known beforehand.
- **Losing a tier** stops new uploads. It doesn't delete what is there.
- **If the gate is down**, uploads are refused and downloads still work. Before the first snapshot loads, keys that aren't in
  `allow` get a 503.

A refused client gets the reason in the `X-Reason` header, with a link to [`/wot`](relay-web.md#web-of-trust) if relay-web runs here.

You are hosting other people's files. Decide how people can reach you about illegal content before you open uploads, and say so on
your relay's [policies page](relay-web.md#policies).

## Pruning

Without `prune`, files are deleted a year after they were last downloaded (`gate.retention`). Keys that `allow` puts in the
first tier keep theirs.

`prune` instead keeps files longer for people closer to you, and small files longer than big ones:

```nix
services.nixRelay.blossom.prune = {
  enable = true;         # needs the gate
  dryRun = false;        # default true: log what would go
  budget = "200G";       # default null: no limit on the total
};
```

| Tier | Up to 2.1 MB | 21 MB |
|---|---|---|
| `tier0` | forever | forever |
| `hop1` | 730 days | 73 days |
| `hop2-top` | 365 days | 36 days |
| `hop2` | 180 days | 18 days |
| `hop2-inactive` | 90 days | 9 days |
| owner no longer in a tier (`strangerKeep`) | 30 days | 3 days |

- The time counts from the last download, or the upload if there was none. A file with several owners goes by the most trusted.
- Over `smallSize` (2.1 MB), the time shrinks in proportion to size (`sizeExponent`), to no less than `minKeep` (a day).
- Over `budget`, the files furthest through their time go first.
- **Profile pictures of people in a tier are never deleted**, whoever uploaded them. The list comes from the relay on this host, or
  `prune.relayUrl`. If the relay can't be read, or the snapshot is bad, nothing is deleted.
- Each tier's time is its `keep` in `gate.tiers`; `null` is forever.

Run it once in its dry run and read `journalctl -u blossom-prune` before turning that off. It deletes through blossom-server's
admin API, with a password generated on the host. Caddy hides `/admin` from the outside.

## Landing page

blossom-server's front page gets relay-web's colours, a header that links back to the relay, and with the gate on a notice about who can
upload. `landing.theme` and `landing.header` change the look. `services.blossom-server.settings.landing.notice` changes the text, and
`""` hides it.

## Metrics

The gate's are on `127.0.0.1:3010/metrics`:

| Metric | Meaning |
|---|---|
| `blossom_gate_decisions_total{code}` | uploads by HTTP status |
| `blossom_gate_disk_used_percent` | the disk that holds the files |
| `blossom_gate_tier_members{tier}` | keys in each tier |
| `blossom_gate_snapshot_loaded`, `_age_seconds`, `_stale`, `_entries`, `_load_errors_total` | the snapshot; stale after 14 days (`gate.staleAfter`) |
