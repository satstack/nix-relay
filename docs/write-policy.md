# Write policy

`writePolicy` decides which events the relay stores. It runs `strfry-policy` as strfry's write policy plugin:
strfry asks it about every event a client publishes, and it accepts, refuses with a message, or drops the
event quietly.

It sees writes only. Reading is [read-gate](read-gate.md)'s job, and how long an event is kept is
[retention](retention.md)'s.

```nix
services.nixRelay.writePolicy = {
  enable = true;
  profile = "public";                        # or "community"
  dryRun = false;                            # default true: accept everything, count what would be refused
  settings = {
    snapshotFile = "/var/lib/wot/wot.tsv";   # "" for none
    deny = [ "<hex pubkey>" ];
    strangers.maxBackdate = "7d";            # changes one value of the profile
  };
};
```

The config is checked when the system is built, so a mistake fails the build and not the relay.

## The two profiles

- **`public`**: anyone may publish any kind, within a budget. Being in the web of trust buys a bigger
  budget. For an open relay.
- **`community`**: strangers may only write *to* your members: replies, reactions, zaps and messages that name
  one of them, and their own profile and relay lists. For a relay that belongs to a group.

Both are JSON files in
[`examples/`](../packages/relay-policy/cmd/strfry-policy/examples). `settings` starts from the one you choose,
and what you set replaces it value by value. Lists, `tiers` included, are replaced whole.

The limits in `public`:

| | `members`, `members-hop1` | `trusted` | `known` | strangers |
|---|---|---|---|---|
| Events per minute (burst) | 120 (600) | 30 (120) | 15 (60) | 10 (30) |
| Bytes per minute (burst) | 5 MB (25 MB) | 2 MB (10 MB) | 500 kB (2 MB) | 500 kB (2 MB) |
| Largest event | 256 kB | 256 kB | 256 kB | 256 kB |
| Oldest event | any | 30 days | 7 days | 3 days |
| Most `p` tags | any | 50 | 20 | 10 |

All of a source address's strangers together get 60 events (burst 120) and 1 MB (burst 4 MB) a minute.
[Web of trust](wot.md) says who is in which tier.

## How an event is judged

The first rule that decides, wins:

1. **Denied and leaked keys** are refused.
2. **Script links** (`blockScriptUris`): an event with a `javascript:` or `vbscript:` link in its content or
   tags is refused, whoever wrote it. Such notes have been posted from stolen keys to attack web clients.
3. **Events the relay fetches itself** (`strfry import`, `stream`, `sync`) are accepted.
4. **Events dated more than `maxFuture` ahead** are refused.
5. **Ephemeral kinds** (`ephemeral`) are judged by source address only. See below.
6. **Authors in a tier** get that tier's limits.
7. **Everyone else** gets `strangers`' limits and rules.

### Limits

These go in a tier or in `strangers`. A tier's limits replace the strangers' ones, so keep every tier at least
as generous.

| Field | Meaning |
|---|---|
| `kinds`, `denyKinds` | kinds accepted, and exceptions: numbers, ranges like `"5000-5999"`, or `"*"` |
| `maxSize` | the whole event as JSON: `"256k"`, or a number of bytes |
| `maxBackdate` | how far in the past `created_at` may be: `"3d"`; unset is no limit |
| `maxPTags` | most `p` tags, except on lists such as kind 3 |
| `rate` | events per author: `{ perMinute = 10; burst = 30; }` |
| `bytes` | bytes per author: `{ perMinute = "500k"; burst = "2M"; }`; `burst` at least `maxSize` |
| `inbox` | tiers only: strangers' rules protect these keys, and in `community` strangers may write to them |

Sizes are decimal: `256k` is 256,000 bytes.

### Rules for strangers

| Field | Meaning |
|---|---|
| `requireAddressed` | refuse events that don't name an `inbox` key (what makes `community`) |
| `ownKinds` | kinds accepted even so: a stranger's own profile and relay lists |
| `ratePerIp`, `bytesPerIp` | budgets per source address: IPv4 address, or IPv6 /64 |
| `duplicateWindow` | the same text (20 characters or more) from any stranger within this time is dropped quietly |
| `fanout` | most threads of `inbox` keys one stranger may reply in per window; stops bots that answer everyone |
| `links` | see the next section |

### Links from strangers

Most reply spam is a link from a new key. With `writePolicy.links.enable` (the default), a stranger's reply,
mention or comment to an `inbox` key that has a link in it is refused, unless the author shows signs of
being a real user: a relay list (kind 10002) or a zap they sent. Links to images, video and audio don't count.

The service `relay-signals` keeps the list of such keys. It scans the relay's own database at start and once a day,
and looks up each refused key on the relays in `links.indexers` and `links.zapRelays`. So a real person's
retry a minute later goes through. The host connects out to those relays for this.

A relay list is easy to fake, so expect this to stop careless spam and not a determined sender.

### Ephemeral kinds

Kinds 20000 to 29999 are messages between apps: remote signers, wallets, calls. strfry drops them after five minutes.
They usually come from throwaway keys, so the author says nothing and the budget is per address:

- `ephemeral.maxSize` (256 kB) and `ephemeral.bytesPerIp` (8 MB a minute, burst 32 MB) are always enforced.
- `ephemeral.ratePerIp` (600 a minute) is only counted while `ephemeral.dryRun` is on, as it is in both profiles.

Publishing them costs the relay little. Sending them to everyone who listens can cost a lot:
[read-gate](read-gate.md) can shed or [charge for](ecash.md) that.

### Size limits

strfry has its own limit on events and refuses bigger ones before the policy sees them. When the policy enforces,
the module raises strfry's limit to the largest `maxSize` in the policy, and its websocket message limit to twice that.
To allow bigger events, raise `maxSize`. The build fails if you set strfry's limit lower than the policy's.

### Tor

Clients that come in through [read-gate's Tor listener](read-gate.md#tor) have no address. Once they AUTH, each key
gets its own per-address budget. Those that don't AUTH share one.

## Rolling it out

1. **Deploy with `dryRun = true`.** Everything is accepted, as if there were no policy. If you are replacing
   another policy, consider going straight to enforcing: during the dry run you have none.
2. **See what it would refuse.** Refusals are logged by strfry: `journalctl -u strfry | grep refused`. Rate, duplicate
   and fan-out refusals are only counted, since they come in floods.
3. **Look for refusals of normal events.** Some kinds are unlike the rest: follow lists (3), mute lists (10000) and
   long-form posts (30023) are big, and apps may republish many lists at once. Loosen the rule for that kind, not
   for everyone.
4. **Set `dryRun = false`.**

### Metrics

strfry starts the plugin, so it can't have a port. Set `metricsFile` to a file in node_exporter's textfile folder:

```nix
{
  services.prometheus.exporters.node = {
    enable = true;
    enabledCollectors = [ "textfile" ];
    extraFlags = [ "--collector.textfile.directory=/var/lib/node-exporter-textfile" ];
  };
  services.nixRelay.writePolicy = {
    metricsFile = "/var/lib/node-exporter-textfile/strfry-policy.prom";
    links.metricsFile = "/var/lib/node-exporter-textfile/relay-signals.prom";
  };
}
```

| Metric | Meaning |
|---|---|
| `strfry_policy_decisions_total{class,action,reason,dry_run}` | every decision; `class` is a tier or `stranger` |
| `strfry_policy_ephemeral_events_total`, `_bytes_total{kind,author,reason}` | ephemeral events by kind |
| `strfry_policy_snapshot_age_seconds`, `_snapshot_load_errors_total` | the web of trust snapshot |
| `strfry_policy_signals_keys`, `_signals_loaded_age_seconds`, `_lookups_total{result}` | the links rule |
| `relay_signals_keys`, `_keys_total`, `_last_scan_keys`, `_last_scan_timestamp_seconds` | the `relay-signals` service |

## Tuning

Change one thing at a time.

- **Many events from a few keys**: lower `strangers.rate`. In *T* minutes a key gets at most `burst + perMinute × T`.
- **Many new keys**: lower `strangers.ratePerIp`, or lengthen `duplicateWindow`.
- **A kind you don't want**: `strangers.denyKinds`, and the tiers' if they shouldn't publish it either.
- **Storage growing**: `maxSize` and `maxBackdate`, then [retention](retention.md).
- **Too few or too many people trusted**: change the tiers' `match`, not their limits.
- **Keys running just under a limit** for hours are a client tuned to it. Refusal counts won't show them, but the
  measurement below does.

### Measuring a change

`measure.sh` replays a sample of the relay's stored events through one or more profiles and reports what each would
accept and refuse. It needs `jq`, and `nak` to fetch over a websocket.

```sh
cd packages/relay-policy/cmd/strfry-policy/examples
export SNAPSHOT=/path/to/wot.tsv
./measure.sh ssh:root@HOST 7200 public.json              # two hours, exported over ssh, read-only
./measure.sh wss://relay.example.com 7200 public.json    # over the websocket: slower, only what the relay serves
./measure.sh sample.jsonl 0 public.json mine.json        # a sample you have, two profiles compared
```

A replay can only show what a policy would *remove*. What today's policy refuses isn't in the sample, and
neither are source addresses, so limits per address need a dry run.

### Finding spam

Two more scripts in the same folder help to find what gets through. They only report. Nothing acts on their
output.

- **`assess.sh`** takes a `measure.sh` folder and lists what strangers send to people in your web of trust, grouped
  into campaigns by similar text and shared links, with how each profile would have done.
- **`reports.sh`** collects [NIP-56](https://github.com/nostr-protocol/nips/blob/master/56.md) reports from relays
  and ranks the reported keys by who reported them. Its `review.txt` quotes text written by strangers, marked with `«…»`:
  if you give it to a language model, treat it as untrusted.

Each script prints its usage when run without arguments. To act on what you find, add keys to `deny`. Retention
then deletes their events on its next pass.
