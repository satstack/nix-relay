# Retention

`retention` deletes events once a day so that the database stays within a size you choose. It decides by who an event
belongs to, its kind and its age, and works while the relay runs.

```nix
services.nixRelay.retention = {
  enable = true;
  dryRun = false;                 # default true: report, delete nothing
  settings.budget = "20G";        # target size of data.mdb; default "3G"
};
```

**Set the budget for your host.** The default of 3 GB is meant for a small server. The database should fit in memory with room
to spare, more than it should fit on the disk ([why](#why-pruning-lowers-cpu-and-memory)).

## How it decides

**Whose event it is.** Usually the author's, by [tier](wot.md). Gift wraps and zap receipts are signed by throwaway or service
keys, so they belong to whoever they are for. People in the snapshot but in no tier are `untiered`, everyone else is
`stranger`. Denied keys' events are deleted at any age.

**Its class.** The first one in `settings.classes` that matches. A class has:

| Field | Meaning |
|---|---|
| `who`, `kinds` | which events; leave out for all |
| `floor` | kept at least this long, whatever the budget: `"90d"`, `"forever"` |
| `cap` | never kept longer |
| `priority` | lower gives up space first |
| `rule` | `"nip69"`: peer-to-peer orders, by their status and expiry |

**The budget.** Everything past its `cap` goes. If what remains is still over the budget, the class with the lowest priority
loses its oldest events first, step by step down to its `floor`, then the next one. If the floors alone don't fit, they are
kept and a warning is logged: the host is too small for what it promises.

The default classes:

| Class | Kept |
|---|---|
| Profiles, follows and relay lists of anyone in the snapshot | forever |
| `members`, `members-hop1` | at least a year, forever if there is room |
| `trusted` | at least 90 days, forever if there is room |
| `known` | up to a year |
| `untiered` | up to 90 days |
| Strangers' profiles, follows and relay lists | up to a year |
| Strangers' machine traffic (DVM jobs, app data, ratings) | up to a day |
| Strangers' gift wraps | up to 14 days; first to go when space is short |
| Everything else | up to 7 days |

Setting `settings.classes` replaces the list. The last class must match everything. Tiers, `allow`, `deny` and the snapshot
come from the [write policy](write-policy.md). Without `writePolicy`, set them in `retention.settings`.

**If the snapshot is configured but missing, retention does nothing and its unit fails**, since everybody would look like a
stranger. Without a web of trust, set `writePolicy.settings.snapshotFile = ""`. Then everyone you haven't listed in `allow` is a
stranger, so check that the classes suit you.

## Rolling it out

1. **Deploy with `dryRun = true`** (the default) and start a pass: `systemctl start strfry-retention`.
2. **Read the report** in `journalctl -u strfry-retention`: what each class holds, how long it would be kept and what would go.
3. **To see which events**, run it by hand as strfry with the config from the unit (`systemctl cat strfry-retention`) and
   `-dry-run -ids /tmp/ids.tsv`.
4. **Set `dryRun = false`.** The first real pass may delete a lot. It works in batches of 1000 with 2 seconds between them, so
   millions of events take hours. `settings.batchSize` and `settings.batchPause` change that.

On a large relay, plan for the scan: on one with 20 million events it took an hour and 8.5 GB of memory, and the database file
grew by tens of gigabytes until the next compaction. After the first real pass there is much less to read.

## Compaction

Deleting frees space inside `data.mdb` for new events, but the file doesn't shrink until it is compacted. After a pass that
deleted something, retention compacts when all of these hold (`retention.compact`):

- the file is at least `minBloat` (1.5) times the size it would have compacted,
- that frees at least `minReclaim` (1 GB),
- the last compaction was at least `minInterval` (20 hours) ago,
- the disk has room for a copy.

Each one restarts strfry and drops every client, so raise `minInterval` on a busy relay.

Without retention, or in its dry run, `compactTimer` compacts every Sunday at 05:00. You can also start one at any time with
`systemctl start compact-strfry-database`.

`settings.ratio` (2.6) is how many bytes of `data.mdb` one byte of event takes after compaction. It turns the budget into
events, and it differs between relays: 2.6 and 3.5 on two we measured. Compare it with
`retention_dense_ratio{source="compact"}` after a few compactions and set yours.

### Live compaction

strfry stays up while the copy is made. Events that arrive meanwhile are replayed into it. strfry then stops for the last few
of them and the swap: 1 to 7 seconds in our runs. The journal says how long it was.

Compaction and retention share a lock, so they never overlap. **Don't run `strfry delete` yourself while a compaction runs**:
the events you delete would come back.

## Why pruning lowers CPU and memory

strfry maps its database into memory. While the pages queries use are in the page cache, reads are cheap. Once they no longer
fit, each miss is a disk read, and the CPU goes to the kernel moving pages in and out. A relay in that state looks
overloaded, though it answers no more queries than before.

What shows it early is strfry's cgroup re-reading pages it recently lost:

```sh
grep workingset_refault_file /sys/fs/cgroup/system.slice/strfry.service/memory.stat    # run twice, compare
```

A steady rise means the database has outgrown its share of memory: lower the budget, or add memory. Free memory as reported by
most tools doesn't show this, because it counts the cache as available.

Deleting helps only partly. It leaves live events scattered among free pages, and compaction packs them together again.

## Metrics

Set `retention.metricsFile` to a file in node_exporter's textfile folder, as for the
[write policy](write-policy.md#metrics).

| Metric | Meaning |
|---|---|
| `retention_last_run_timestamp_seconds`, `retention_run_seconds` | when it last ran, and for how long |
| `retention_dry_run` | 1 in a dry run |
| `retention_scanned_bytes`, `retention_projected_bytes`, `retention_budget_bytes` | events before and after the pass, and the budget |
| `retention_floors_over_budget` | 1 when the floors alone don't fit: worth an alert |
| `retention_class_events`, `_bytes`, `_cutoff_seconds`, `_deleted_events`, `_deleted_bytes` | per class |
| `retention_delete_failed`, `retention_delete_batch_max_seconds` | failed deletes, and the longest batch. Publishing waits during a batch |
| `retention_db_ratio`, `retention_db_bloat`, `retention_dense_ratio` | how full the file is |
| `retention_compact_requested`, `retention_last_compact_timestamp_seconds`, `_bytes`, `_down_seconds` | compaction |

## The older prune job

`prune` is the predecessor of retention: a quarterly job that stops the relay, exports everything, keeps what your own Deno
function returns true for, and imports it again. It is off by default and can't run together with a deleting `retention`.
Use it only if you need a rule retention can't express.

```nix
{
  security.doas.enable = true;
  services.nixRelay.prune = {
    enable = true;
    policyFile = ./prune-policy.ts;    # export function shouldKeepEvent(event, line): boolean
  };
}
```

NIP-69 orders are handled before your function sees them. The relay is down for the whole run, minutes or more. If the import
fails, the old database is put back.
