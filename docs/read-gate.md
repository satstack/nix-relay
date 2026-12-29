# read-gate

Most of a public relay's traffic is reading, and most of that is a few greedy clients: crawlers paging through
the whole store, and live subscriptions to everything. strfry has no way to limit them. `readGate` puts a
websocket proxy in front of it that can.

```
client ──► Caddy ──► read-gate ──► strfry
```

```nix
services.nixRelay.readGate = {
  enable = true;
  dryRun = false;                          # default true: count and log, refuse nothing
  snapshotFile = "/var/lib/wot/wot.tsv";   # default null: only `allow` and `operators` are in a tier
};
```

Normal clients ask for particular people, threads or mentions and don't notice it.

## What it does

- **Asks every client to AUTH** (NIP-42) and puts it in its key's [tier](wot.md). Clients that don't answer are
  `anonymous`. Those with a key in no tier are `stranger`.
- **Refuses anonymous requests for everything.** A filter like `{}` or `{"since":…}` gets
  `CLOSED auth-required`. (`bulk.refuseAnonymousAll`)
- **Ends live subscriptions to everything.** After the stored events, a stranger's subscription to every kind is closed.
  Tiers with `firehose = true` keep theirs.
- **Limits bulk reads** (`bulk`) to a budget per address: 16 MiB at once, refilled at 1 MiB a minute. Tiers with
  `bulk = true` are exempt.
- **Passes on everything else.** strfry still does the filtering, storage and NIP-77 sync. Syncing with negentropy
  never counts against the budget, and refusals point crawlers to it.

By default, all of read-gate's tiers have both exemptions.

### How a request is classed

| Scope | Filter | Example | Limit for strangers |
|---|---|---|---|
| `scoped` | names events, authors, or a tag | `{"#p":["…"]}` | none, counted |
| `kinds` | only narrowed by kind or category | `{"kinds":[1]}` | bulk budget for stored events; live part is kept |
| `historic` | not narrowed, `until` in the past | `{"until":…,"limit":500}` | bulk budget |
| `all` | not narrowed at all | `{"limit":500}` | anonymous: refused. AUTHed: bulk budget, then closed |

A request with several filters gets the broadest one's class. The tags `#k`, `#K`, `#l`, `#L`, `#m` and `#M` name a
category, so they count as narrowing by kind.

The budget is shared by everyone behind an IPv4 address or an IPv6 /64. A key in a tier without `bulk = true` gets a
budget of its own. When it runs out, the subscription is cut, and new ones are refused until a quarter
has refilled.

## Shedding

`shed.enable` protects the host's memory during bursts of ephemeral events (kinds 20000 to 29999). Without it, when such
events come in faster than clients take them, strfry holds the difference in memory without a limit until the kernel
kills it. Turn it on if your relay carries busy ephemeral kinds or has little memory.

A client with `shed.queueBytes` (64 KiB) of them waiting misses further ones until it catches up. Stored events and
all other kinds are never dropped. It treats every tier alike and has no dry run.

## Connection cap

Every connection costs the host about 0.4 MB of memory, whatever it does. `connections.max` caps how many there are and
`connections.reserve` (a sixth of it) keeps some for your tiers:

```nix
services.nixRelay.readGate.connections = {
  max = 6000;
  reserve = 1000;
};
```

- Until strangers have used `max` less `reserve`, nothing changes.
- After that, a new client has 10 seconds to AUTH as a key in a tier. Until it does it can publish but not read, and if
  it doesn't it is closed. Its address then gets a 503 for 10 minutes, unless room opens up.
- At `max`, new connections get a 503. Open ones are never closed to make room.

To size it, divide the memory you can spare by 0.4 MB, leaving room for the database. Set `reserve` to several times
the tiered connections you expect, since newcomers may use half of it.

One address can hold many connections, so add a limit per address to your firewall as well. A full relay also turns
away uptime monitors, which will report it as down unless they AUTH.

## Tor

Tor clients all arrive from the local tor daemon, so limits per address can't tell them apart. `tor.enable` opens a second
listener where **every read needs AUTH**. Point the onion service at it:

```nix
{
  services.tor = {
    enable = true;
    relay.onionServices.nostr = {
      version = 3;
      map = [ { port = 80; target = { addr = "127.0.0.1"; port = 8082; }; } ];
    };
  };
  services.nixRelay.readGate.tor = {
    enable = true;
    onionHosts = [ "<56 characters>.onion" ];   # else every AUTH there fails
    dryRun = true;                              # default, separate from readGate.dryRun
    requireTier = false;                        # true: only keys in a tier may read
  };
}
```

The hostname is in `/var/lib/tor/onion/nostr/hostname` once tor has started.

All Tor clients share one bulk budget. Publishing doesn't need AUTH, but clients that did AUTH get their own limits in the
[write policy](write-policy.md#tor).

The dry run overstates how many clients you would lose: many only AUTH once a relay demands it.
`read_gate_auth_required_connections_total` shows how many do when asked.

## Metered kinds

`metered` charges readers outside the tiers for events of some kinds, paid with Cashu ecash. Publishing them stays free.
[Metering](ecash.md) explains why you might, and how to set it up.

A subscription to nothing but metered kinds is closed, with one message per connection that says how to pay. One that
asks for other kinds too stays open and gets those: strfry is asked for it without the metered kinds, so it doesn't spend
time on events nobody will get. If the client pays or AUTHs as someone in a tier, read-gate asks again with them, for live
events only. A subscription that names no kinds can't be narrowed like that, so its metered events are dropped one by one.

## Rolling it out

1. **Deploy with `dryRun = true`** (the default). `bulk.dryRun` follows it.
2. **Read the log for a few days**: `journalctl -u read-gate`. A `firehose` line is a subscription it would end, `bulk` an
   address over budget, `anonymous-all` a refused request for everything. Each has the address and the filters.
3. **Exempt what you want to serve**, such as your own monitors: have them AUTH, and put their key in `allow` with a tier.
4. **Set `dryRun = false`.** Clients of people in your tiers AUTH when asked and carry on.

Clients all reconnect when read-gate restarts, and their first requests come at once. That spike is not
a sign that the limits don't work.

## Limits worth knowing

- **Scoped reads and live `kinds` subscriptions are counted, not limited.** A client asking for specific tags can still read
  a lot.
- A crawler with many addresses gets a budget for each.
- Budgets and probation are in memory, so a restart resets them. Metering balances are on disk.
- `memoryMax` (default `25%`) is a backstop: over it read-gate is restarted, and strfry is spared. A relay with 13,500
  clients used about 700 MB.
- The snapshot can arrive after read-gate has started. Alert on `read_gate_snapshot_loaded == 0`.

## Metrics

On `127.0.0.1:9472/metrics` (`metricsPort`). `class` is `anonymous`, `stranger` or a tier. In a dry run the
refusal counters count what would have been refused.

| Metric | Labels | Meaning |
|---|---|---|
| `read_gate_connections` | class | open connections |
| `read_gate_sent_bytes_total` | class | bytes sent to clients, before compression |
| `read_gate_reqs_total` | class, scope | requests |
| `read_gate_auth_total` | result | answers to the AUTH challenge: `ok`, `invalid` |
| `read_gate_auth_required_connections_total` | listener, answered | connections told `auth-required`, and whether they then AUTHed |
| `read_gate_subscriptions_refused_total` | reason | bad subscription ids (`id`), or too many waiting (`many`) |
| `read_gate_dry_run`, `read_gate_bulk_dry_run`, `read_gate_tor_dry_run`, `read_gate_metered_dry_run` | | 1 while that part refuses nothing |
| **Firehoses** | | |
| `read_gate_firehoses_total` | class, scope, outcome | live subscriptions `ended` or `kept` |
| `read_gate_firehose_bytes_total` | class, scope, outcome | what they were sent. `ended` in a dry run is what enforcing would save |
| `read_gate_anonymous_all_refused_total` | | anonymous requests for everything |
| **Bulk reads** | | |
| `read_gate_bulk_bytes_total` | class, scope | stored events sent to unscoped requests |
| `read_gate_bulk_refused_total` | class, scope, at | refused at the `req`, or cut mid-`stream` |
| `read_gate_bulk_budget_bytes` | kind | the budget: `burst`, `per_minute` |
| `read_gate_bulk_buckets`, `read_gate_bulk_exhausted` | | addresses and keys with a budget partly spent, and over it |
| **Connection cap** | | |
| `read_gate_connections_max` | who | the cap: `total`, `outsiders` |
| `read_gate_connection_slots` | state | in use: `outsider`, `probation`, `tiered` |
| `read_gate_connections_refused_total` | reason | 503s: `full`, `probation-full`, `cooldown` |
| `read_gate_probation_total` | outcome | `tiered`, `expired`, `left` |
| **Shedding** | | |
| `read_gate_shed_events_total`, `read_gate_shed_bytes_total` | class, kind | ephemeral events dropped |
| `read_gate_shed_queue_bytes` | | the limit |
| **Tor** | | |
| `read_gate_tor_connections` | | open connections |
| `read_gate_tor_sessions_total` | auth | closed ones by when they AUTHed: `first`, `later`, `never`, or `idle` |
| `read_gate_tor_auth_total` | result | answers to the challenge |
| `read_gate_tor_refused_total` | class, scope | reads refused for want of AUTH |
| **Metering** | | |
| `read_gate_metered_bytes_total`, `read_gate_metered_events_total` | class, kind, phase, outcome | `paid`, `withheld`, or `exempt` (in a tier); `phase` is `stored` or `live`. Kinds stripped from a subscription aren't in `withheld`: strfry never sent them |
| `read_gate_metered_stripped_total` | class | subscriptions passed on without the metered kinds they named |
| `read_gate_metered_restored_total` | class | those given them back after a payment or AUTH |
| `read_gate_metered_refused_total` | class, kind, at | subscriptions closed for want of credit |
| `read_gate_metered_told_total` | | connections told how to pay |
| `read_gate_metered_payments_total` | result | `ok`, `resumed`, or an [error code](ecash.md#protocol) |
| `read_gate_metered_sats_total` | | sats received |
| `read_gate_metered_credits`, `read_gate_metered_credit_bytes` | | tokens with credit left, and how much |
| `read_gate_metered_bytes_per_sat` | | the price |
| **Snapshot** | | |
| `read_gate_snapshot_loaded`, `read_gate_snapshot_age_seconds`, `read_gate_snapshot_entries` | | the web of trust snapshot |
| `read_gate_snapshot_load_errors_total` | | files rejected; the last good one stays |
| `read_gate_tier_members` | tier | keys the snapshot puts in each tier |
