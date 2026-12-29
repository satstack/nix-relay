# Grafana dashboard

[`grafana/relay.json`](../grafana/relay.json) puts one relay's health on a single screen:
read-gate, strfry's own counters, node_exporter egress, the relay-exporter probe, and rows for
strfry-policy and blossom-gate. It's meant for whoever runs the relay, so it shows how the relay is
doing and leaves out numbers that only matter when tuning. Those stay in Prometheus. The dashboard
doesn't name any relay or host: the Relay dropdown lists whatever relays Prometheus has metrics for.

## Deploying it

The flake exports the dashboard as `packages.<system>.grafana-dashboards`, a folder holding
`relay.json`. Point a Grafana file provider at that folder, or link the file into a folder you
already provision:

```nix
services.grafana.provision.dashboards.settings.providers = [{
  name = "nix-relay";
  type = "file";
  options.path = nix-relay.packages.${system}.grafana-dashboards;
}];
```

Its uid is `nix-relay-read-gate`. If Grafana logs a conflict, delete the copy you imported by hand
earlier.

## Labels it expects

The dashboard picks a relay, then finds that relay's metrics by its labels. Set up the scrape jobs
like this:

| Source | Expected labels | Used for |
|---|---|---|
| read-gate `/metrics` | a `relay` label set on the scrape target (e.g. `relay.example.com`); target `<host>:<port>` | the Relay dropdown, every read-gate panel, and the host (the part of `instance` before `:`) |
| strfry `/metrics` | `instance` equal to the relay name | strfry rows |
| node_exporter | `instance` is `<host>:<port>` | Host and NIC, wire egress. strfry-policy and relay-signals reach Prometheus through its textfile collector (`metricsFile`), so they carry the same `instance` |
| [relay-exporter](#relay-exporter-the-outside-view) (optional) | `relay` is `wss://<relay>` or `wss://<sub>.<relay>` | External probe tile, probe rows |
| blossom-gate `/metrics` | target `<host>:<port>` | blossom-gate row |

The Host (hidden) and NIC dropdowns follow from the relay you pick, so switching relays also
switches the node_exporter host.
The Kind dropdown (all by default) narrows the kind panels (under Connections and egress) to the kinds you pick.

## Coverage

What's on the dashboard, and why the rest isn't.

### read-gate

| Metric | Shown | Why |
|---|---|---|
| `read_gate_dry_run`, `read_gate_bulk_dry_run`, `read_gate_metered_dry_run` | Overview tiles, Metered kinds row, annotations | shows whether the gate is enforcing |
| `read_gate_snapshot_loaded`, `read_gate_snapshot_age_seconds` | WoT snapshot tile | the gate starts without a snapshot; until one loads, only `allow` keys have tiers |
| `read_gate_connections` | Overview, Connections and AUTH rows | load, and how many connections are AUTHed |
| `read_gate_sent_bytes_total` | Overview, egress row | what the relay sends |
| `read_gate_reqs_total` | REQs row | what clients ask for |
| `read_gate_subscriptions_refused_total` | Refused subscription ids | a broken client, or someone trying to use up read-gate's memory |
| `read_gate_firehoses_total`, `read_gate_firehose_bytes_total` | Firehoses row | live firehoses, and what ending them saves |
| `read_gate_bulk_bytes_total`, `read_gate_bulk_refused_total`, `read_gate_bulk_budget_bytes` | Bulk row | what crawlers cost, and what the budget refuses. Bulk bytes by class is a pie over the range: each class's bulk share of its own payload is a ratio, so it can't be one |
| `read_gate_anonymous_all_refused_total` | Bulk refusals | the other refusal read-gate makes |
| `read_gate_metered_bytes_total`, `read_gate_metered_refused_total`, `read_gate_metered_told_total` | Metered kinds row | what charging withholds, and whether refused clients ask again in a loop |
| `read_gate_metered_stripped_total`, `read_gate_metered_restored_total` | no | `withheld` bytes already show what stripping misses |
| `read_gate_metered_sats_total`, `read_gate_metered_payments_total` | Metered kinds row | whether anyone pays, and why payments fail |
| `read_gate_metered_credit_bytes`, `read_gate_metered_credits` | Credit not used yet | what the relay still owes its customers |
| `read_gate_metered_events_total`, `read_gate_metered_bytes_per_sat` | no | bytes are what's charged for; the price is a setting, shown on `/metering` |
| `read_gate_auth_total` | AUTH row | AUTH failures point to a client or clock problem |
| `read_gate_bulk_buckets`, `read_gate_bulk_exhausted` | no | how many addresses are locked out right now. The refusal rate already shows crawler pressure; these matter when tuning the budget |
| `read_gate_connections_max`, `read_gate_connection_slots`, `read_gate_connections_refused_total`, `read_gate_probation_total` | no | only with a [connection cap](read-gate.md#connection-cap). If you set one, alert on refusals with reason `full` |
| `read_gate_shed_events_total`, `read_gate_shed_bytes_total`, `read_gate_shed_queue_bytes` | no | only with [shedding](read-gate.md#shedding) on |
| `read_gate_tor_*` | no | only with the [Tor listener](read-gate.md#tor) |
| `read_gate_snapshot_entries`, `read_gate_tier_members` | no | change only when the WoT changes. A broken snapshot is better caught by an alert (members drop to 0) |
| `read_gate_snapshot_load_errors_total` | no | a rejected push leaves the old snapshot in place, so its age keeps growing on the tile. Worth an alert |

### strfry

| Metric | Shown | Why |
|---|---|---|
| `nostr_client_messages_total`, `nostr_relay_messages_total`, `nostr_events_total` | strfry row | what stock strfry exports |
| `nostr_event_writes_total` | Event writes by result | what happens to EVENTs clients send: stored, duplicate, refused by the write policy, invalid |
| `nostr_notice_errors_total` | NOTICE errors by reason | a jump usually means one misbehaving client |
| `nostr_connections_opened_total`, `nostr_connections_closed_total`, `nostr_http_requests_total` | strfry connections | churn, and open connections on relays without read-gate in front |
| `nostr_websocket_bytes_total` | strfry websocket bytes | what permessage-deflate saves. Added when a connection closes, so long connections arrive in lumps |

The last four come from nix-relay's strfry patch (`packages/strfry-quiet-logs-metrics.patch`), which
moves strfry's per-event and per-connection INFO lines to debug and counts them here instead. Their
panels stay empty on stock strfry.

`nostr_events_total` counts events strfry stored, by kind. A relay sees hundreds of kinds, and a time
series for each makes Grafana crawl, so the panels keep the busiest over the selected range. They sit under Connections and egress, not in the strfry row: Kind mix, a pie of the top 10, and Events by kind, a rate for the top 25.

### relay-exporter (the outside view)

A separate project that probes relays from another machine. Without it these panels stay empty. Any prober
that exports the same metrics will do.

| Metric | Shown | Why |
|---|---|---|
| `nostr_relay_up`, `nostr_relay_{open,read,write_confirm}_ok` | External probe tile, Probe results | whether the relay works from outside, through Caddy and read-gate |
| `nostr_relay_{open,read,write}_duration_ms` | Probe latency | slowness before failure |
| `nostr_relay_last_success_unixtime` | no | the `_ok` gauges already show this |
| `nostr_relay_probe_runs_total`, `nostr_relay_probe_errors_total` | no | the exporter's own health, not the relay's |

### node_exporter

| Metric | Shown | Why |
|---|---|---|
| `node_network_transmit_bytes_total`, `node_network_receive_bytes_total` | Wire egress, Payload vs wire | egress is the relay's main cost |
| CPU, memory, disk | no | covered by Node Exporter Full. Disk free on strfry's database filesystem is the one worth adding here if a single screen matters more |

### strfry-policy and relay-signals

These come through node_exporter's textfile collector. The row stays empty until
[`metricsFile`](write-policy.md#metrics) is set.

| Metric | Shown | Why |
|---|---|---|
| `strfry_policy_decisions_total` | two decision panels | what the write policy accepts and refuses |
| `strfry_policy_ephemeral_events_total` | Ephemeral events by kind and author | which ephemeral kinds come here and whether the web of trust sends any, while `ephemeral.dryRun` only measures them |
| `strfry_policy_snapshot_age_seconds`, `strfry_policy_signals_loaded_age_seconds`, `relay_signals_last_scan_timestamp_seconds` | Policy inputs age | the policy is only as good as its inputs |
| `strfry_policy_snapshot_load_errors_total` | Snapshot load errors | a rejected snapshot |
| `strfry_policy_signals_keys`, `strfry_policy_lookups_total`, `relay_signals_keys`, `relay_signals_keys_total`, `relay_signals_last_scan_keys` | no | for tuning relay-signals, not for health |

### blossom-gate (empty until scraped)

| Metric | Shown | Why |
|---|---|---|
| `blossom_gate_decisions_total` | Decisions by status code | uploads accepted and refused |
| `blossom_gate_snapshot_age_seconds`, `blossom_gate_disk_used_percent` | Snapshot and disk | a full disk stops uploads |
| `blossom_gate_tier_members` | Tier members | quotas depend on the tiers |
| `blossom_gate_snapshot_loaded`, `_stale`, `_entries`, `_load_errors_total` | no | age covers them; `_stale` is meant for alerting |
