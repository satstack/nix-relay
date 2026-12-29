# Web of trust

The write policy, read-gate, retention, relay-web and the Blossom gate can all treat people differently
by how close they are to you in the follow graph. They read one file, a **snapshot** of that graph, and sort
keys into **tiers** by it. A key in no tier is a **stranger**.

None of them needs a snapshot. Without one, only the keys you list yourself are in a tier.

## Hops and tiers

A key's **hop** is its distance from the root of the snapshot, normally you: 0 is you, 1 is who you follow, 2 is
who they follow. The default tiers for the relay:

| Tier | Who |
|---|---|
| `members` | hop 0, and the relay's `operators` |
| `members-hop1` | hop 1 |
| `trusted` | hop 2, `active` |
| `known` | hop 2, `inactive` (the write policy and retention only) |

Keys further out are in the snapshot but in no tier, so they get a stranger's limits. Retention keeps
their events longer than a stranger's.

A tier is a name and a `match`. The first tier that matches wins:

```nix
{ name = "trusted"; match = { hop = 2; status = "active"; topByPpr = 5000; }; }
```

`match` takes `hop`, `status`, and `topByPpr` (only the best N by the `ppr` column). A tier without a `match` has
only the keys you list. Each service has its own tier list, because each attaches different limits:

| Service | Tiers | Snapshot |
|---|---|---|
| Write policy | `writePolicy.settings.tiers` | `writePolicy.settings.snapshotFile` |
| Retention, relay-web | the write policy's | the write policy's |
| read-gate | `readGate.tiers` | `readGate.snapshotFile` |
| Blossom | `blossom.gate.tiers` | `blossom.gate.snapshotFile` |

Setting a tier list replaces it whole.

## Allow and deny

```nix
{ config, ... }:
let
  friends = { "<hex pubkey>" = "trusted"; };
  blocked = [ "<hex pubkey>" ];
in
{
  services.nixRelay = {
    writePolicy.settings = { allow = friends; deny = blocked; };   # retention follows
    readGate.allow = friends;
    blossom.gate.allow = builtins.mapAttrs (_: _: "hop2") friends; # its tiers have other names
    blossom.gate.deny = blocked;
  };
}
```

- `allow` puts a key in a tier whatever the snapshot says, so it can also lower one.
- `deny` beats everything. A denied key can't publish or upload, and retention deletes what it published.
- A key the snapshot marks `leaked` is refused like a denied one, even if it is on the allow list.
- `readGate.deny` only keeps a key out of the tiers. It doesn't stop anyone reading, since a new key is free.

## Snapshot input

A text file with tab-separated columns. This is a complete one:

```
# frenometer wot v1
# generated 2026-01-01T00:00:00Z
pubkey	hop	status
79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798	0	active
c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5	1	active
```

- The first line must be exactly `# frenometer wot v1`. Set `# generated`, or its age is taken from the file.
- Then the column names, then a row per key. `pubkey` (hex), `hop` and `status` are required. `ppr` is needed
  if a tier uses `topByPpr`. `followers` and `hop1_followers` are shown by relay-web's lookup. Order doesn't
  matter, and unknown columns are ignored.
- `status` is a lower-case word. `active` is a key whose own follows were crawled, `inactive` one that is only
  followed, and `leaked` one whose secret key is public. Any other status gives a key no tier, unless a tier names it.

Any tool can write this file. The format comes from frenometer, a separate project that crawls follow lists from
your key outwards. For a handful of people, writing it by hand is fine, though `allow` is simpler.

### Installing it

- Make it readable by everyone: the services run as different users.
- Write it to another name in the same folder and rename it into place, so nobody reads half a file.
- The services check it every 30 seconds and load a new one without a restart. It doesn't have to exist when
  they start.
- A file with any malformed line is rejected whole, and the last good one stays in use.
- An old snapshot keeps working. Watch its age (`read_gate_snapshot_age_seconds`,
  `strfry_policy_snapshot_age_seconds`) if you rebuild it on a schedule.

To check a file before installing it, run a service's own check with a config that names it:

```sh
nix shell github:satstack/nix-relay#relay-policy
cat > check.json <<'EOT'
{ "listen": "127.0.0.1:1", "upstream": "ws://127.0.0.1:1", "hosts": ["localhost"],
  "snapshotFile": "wot.tsv",
  "tiers": [ { "name": "members", "match": { "hop": 0 } }, { "name": "follows", "match": { "hop": 1 } } ] }
EOT
read-gate -check -config check.json      # logs the number of keys in each tier
```
