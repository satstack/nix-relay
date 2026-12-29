# strfry

`services.nixRelay.enable` runs strfry through nixpkgs' `services.strfry` and adds a site to Caddy.
This page covers the relay itself. The parts in front of it and beside it have their own pages.

## Settings

Anything strfry can do is in `services.strfry.settings`. nix-relay sets its values as defaults, one by one,
so you can change one and keep the rest:

```nix
services.strfry.settings.relay.maxSubsPerConnection = 40;
```

What it sets:

- `relay.info` from `relayInfo`, the port (`port`, 8080), the open file limit (`nofiles`, 65536) and the header
  with the client's address (`realIpHeader`).
- `dbParams.noReadAhead = true`. With read-ahead, a database larger than memory fills the page cache with
  pages nobody asked for, until reads stall while writes still work. Without it the only cost is a slower
  start after a reboot.
- `events.maxEventSize` and `relay.maxWebsocketPayloadSize` from the [write policy](write-policy.md#size-limits),
  when it is enforcing.

`operators` lists the relay's own keys, by default `relayInfo.pubkey`. They go in the first tier of the
write policy, read-gate and retention, so the relay always accepts and keeps their events.

### The package

strfry is upstream's 1.1.3 with its version string fixed and two patches:

- **`strfry-quiet-logs-metrics.patch`** moves the log line per event and per connection to debug level and
  counts them in `/metrics` instead. On a busy relay those lines fill the journal, and the journal's
  cache then pushes the database out of memory. `strfry --verbosity=1` brings them back.
- **`strfry-export-after-lev-id.patch`** adds `strfry export --after-lev-id`, which
  [compaction](retention.md#live-compaction) needs.

If you set `services.nixRelay.package` to another strfry, compaction fails without the second patch.

## Memory

strfry reads its database through the page cache, so the relay is fast while the busy part of `data.mdb`
fits in memory. `memoryLow` (default `40%`) asks the kernel to take memory from other services' caches
first. It sets `MemoryLow=` on `strfry.service` and `system.slice`; `null` turns it off.
[Retention](retention.md#why-pruning-lowers-cpu-and-memory) explains how to tell when the database no longer fits.

## Caddy

The site serves `virtualHosts`, or `relayName` if that is empty. It handles CORS, `/favicon.ico`
(`faviconFile`) and files under `/static/` (from `staticRoot`, `/var/www/<relayName>` by default).

- `caddy.extraHandlers` adds your own directives, before the relay's.
- `caddy.enable = false` leaves the site out, if you run another proxy. read-gate, relay-web and the Blossom
  gate need it on.

**strfry's metrics are public** at `https://<relay>/metrics`, so that a Prometheus elsewhere can scrape them.
They hold totals by kind and message type, and no addresses or keys. To close them:

```nix
services.nixRelay.caddy.extraHandlers = ''
  handle /metrics {
      respond 404
  }
'';
```

If `faviconFile` doesn't show up, check `journalctl -u systemd-tmpfiles-resetup` for "unsafe path
transition". Something else owns a folder above `staticRoot`, often an ACME webroot at `/var/www`.

## NIP-05

`nip5` is the content of `/.well-known/nostr.json`, checked when the system is built:

```nix
services.nixRelay.nip5 = ''
  {
    "names": { "_": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }
  }
'';
```

## Command line

`shellAliases` (on by default) adds two bash and fish aliases that run as the strfry user through `doas`, so
they need `security.doas.enable`:

```sh
strfry info
strfry export > events.jsonl
strfry compact /var/lib/strfry/backup.mdb     # a folder the strfry user can write to
strfry scan '{"kinds":[1],"limit":10}'
strfry delete --dry-run --filter '{"authors":["<hex>"]}'
strfry-space-report --top=20          # what takes up space, by kind and author
```

A long `scan` or `export` makes the database file grow while it runs, because LMDB can't reuse pages an
open reader might still need. The space comes back at the next compaction.

`strfry-space-report` runs on Deno and downloads a library from `deno.land` the first time.

## Prometheus

`prometheus.enable` runs a Prometheus on the host and scrapes strfry. It is also what relay-web's
[status page](relay-web.md#status) reads. If you have a Prometheus elsewhere, leave it off and add your own
jobs; [the dashboard page](dashboard.md#labels-it-expects) lists the labels to use.

## Many connections

`networkTuning.enable` widens the local port range and shortens `tcp_fin_timeout`. Turn it on when a relay with
thousands of clients logs `EADDRNOTAVAIL`: every client uses a local port between Caddy and the relay.

## Your own write policy script

If the [built-in write policy](write-policy.md) doesn't suit you, `writePolicyScript` runs any strfry
[write policy plugin](https://github.com/hoytech/strfry/blob/master/docs/plugins.md) instead. You can't use both.
The usual choice is a Deno script:

```nix
{ config, pkgs, ... }:
{
  services.nixRelay.writePolicyScript = pkgs.writeShellScript "strfry-policy" ''
    exec ${config.services.nixRelay.denoPackage}/bin/deno run -A --no-lock ${./strfry-policy.ts}
  '';
}
```

With a script set, the module turns off `MemoryDenyWriteExecute` and `SystemCallFilter` on the strfry unit, which
Deno can't run under, and points `DENO_DIR` at `/var/lib/strfry/cache`.
