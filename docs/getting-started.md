# Getting started

## What you need

- A NixOS host with flakes. nix-relay is tested against NixOS 26.11 on `x86_64-linux`. `aarch64-linux`
  is untested, and Blossom isn't available there.
- A DNS name pointing at it, and ports 80 and 443 open. Caddy gets the certificate by itself.
- Your Nostr public key in hex. `nak decode npub1…` converts an npub.

How much memory it needs depends mostly on how many clients are connected (about 0.4 MB each) and on the size
of the database, which is fast while it fits in memory. [Retention](retention.md) keeps it to a size you choose. Leave
disk space for a second copy of the database, which compaction makes.

## 1. A plain relay

Add the flake and import `nixosModules.default`, as in the [README](../README.md#quick-start). nix-relay
pins its own nixpkgs, so its packages are the ones that were tested. To share your host's instead, set
`inputs.nix-relay.inputs.nixpkgs.follows = "nixpkgs"`.

```nix
{
  networking.firewall.allowedTCPPorts = [ 80 443 ];
  services.caddy.enable = true;

  services.nixRelay = {
    enable = true;
    relayName = "relay.example.com";
    faviconFile = ./favicon.png;
    relayInfo = {
      description = "A public Nostr relay.";
      pubkey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      contact = "admin@example.com";
    };
  };
}
```

nix-relay adds a site to Caddy but doesn't turn Caddy on or open the firewall. Deploy, then check
from another machine:

```sh
curl -H 'Accept: application/nostr+json' https://relay.example.com    # the relay's NIP-11 document
nak event -c 'hello' wss://relay.example.com                          # publish
nak req -k 1 -l 5 wss://relay.example.com                             # read back
```

This relay stores whatever anyone sends and serves it to anyone who asks. Don't leave it like that
for long on a public address.

## 2. Protect it

Turn these on in this order. Each one that refuses or deletes starts in a dry run: it logs and counts
what it would do. Look at that for a few days, then set its `dryRun = false`.

```nix
{
  services.nixRelay = {
    # Counters, and the status page that shows them.
    prometheus.enable = true;

    # Who may publish what.
    writePolicy = {
      enable = true;
      profile = "public";              # or "community"
      settings.snapshotFile = "";      # no web of trust yet
      dryRun = true;
    };

    # Who may read how much.
    readGate = {
      enable = true;
      dryRun = true;
    };

    # What is kept.
    retention = {
      enable = true;
      settings.budget = "20G";         # size of the database file
      dryRun = true;
    };

    # Pages in place of strfry's, including the policies above in words.
    web.enable = true;
  };
}
```

1. **[Write policy](write-policy.md).** Start with `public` for an open relay, or `community` if strangers
   should only be able to write to your members. In its dry run everything is still accepted.
2. **[read-gate](read-gate.md).** Its defaults stop the clients that cost most: crawlers paging through
   the whole store and subscriptions to every kind.
3. **[Retention](retention.md).** Set `budget` for your disk and memory. Read the dry run's report
   (`journalctl -u strfry-retention`) before letting it delete.
4. **[relay-web](relay-web.md).** Tells people what the rules are.

### With a web of trust

Without one, everybody but you is a stranger to these services. The limits still work, but they are the
same for everyone. A [web of trust snapshot](wot.md) lets them tell the people you follow, and the people
those follow, from the rest. Give the same file to each:

```nix
{ ... }:
let
  snapshot = "/var/lib/wot/wot.tsv";
in
{
  services.nixRelay = {
    writePolicy.settings.snapshotFile = snapshot;   # retention and relay-web follow this one
    readGate.snapshotFile = snapshot;
    blossom.gate.snapshotFile = snapshot;           # if you run Blossom
  };
}
```

**Always set `writePolicy.settings.snapshotFile`.** Its default is a path (`/var/lib/frenometer/wot.tsv`)
that your host may not have. With a missing file the write policy treats everyone as a stranger, and
retention refuses to run. For no snapshot, set it to `""`.

## What runs on the host

Everything but Caddy listens on 127.0.0.1.

| Unit | Port | On with |
|---|---|---|
| `strfry` | 8080 | `enable` |
| `read-gate` | 8081; 8082 for Tor; metrics on 9472 | `readGate.enable` |
| `relay-web` | 8090 | `web.enable` |
| `relay-signals` | | `writePolicy.enable` |
| `strfry-retention.timer` | | `retention.enable`, daily at 04:30 |
| `compact-strfry-database.timer` | | `compactTimer.enable`, Sundays at 05:00 |
| `blossom-server`, `blossom-gate` | 3000, 3010 | `blossom.enable`, `blossom.gate.enable` |
| `blossom-prune.timer` | | `blossom.prune.enable`, daily at 05:15 |

The write policy has no unit. strfry starts it, so its log lines are in `journalctl -u strfry`.

A request goes from Caddy to read-gate to strfry. Requests that aren't for the relay (no websocket, no
NIP-11 header) go to relay-web.

## Backups

| Path | What | If you lose it |
|---|---|---|
| `/var/lib/strfry` | every event | gone, unless other relays have them |
| `/var/lib/private/read-gate` | ecash you collected and customers' balances, with [metering](ecash.md) | **money**, gone |
| `/var/lib/blossom-server` | media and its database | gone |
| `/var/lib/relay-signals` | which strangers look real | rebuilt from the database and other relays |

Don't copy `data.mdb` while strfry runs. `strfry compact /var/lib/strfry/backup.mdb` writes a consistent copy of
a live database, and `strfry export > events.jsonl` a portable one ([command line](strfry.md#command-line)).

## Updating

Point the input at the new tag and rebuild. Read the [release notes](releases) first: options can change between 0.x
versions.

A deploy that restarts strfry, read-gate or Caddy drops every client. They reconnect at once and ask for
their stored events again, so expect a few minutes of heavier traffic.
